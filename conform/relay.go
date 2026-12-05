// Package conform checks a Homereach device implementation against SPEC.md. It plays the relay: the device
// under test connects to it, and it drives every case from the relay side, including conditions a real
// relay rarely produces on demand (tiny windows, TCP-fragmented records, back-pressure, resets mid-stream).
// It also plays the browser, over the streams it opens, so no DNS, public CA or real relay is involved.
package conform

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/homereach/homereach/mux"
	"github.com/homereach/homereach/relay"
)

// Options configures the conformance relay.
type Options struct {
	Listen   string // device-facing address, e.g. 127.0.0.1:8443
	Domain   string // relay domain D; the device connects to connect.D. Default "test.local"
	StateDir string // keeps the test CA, so a device's certificate from an earlier run stays valid
	Auth     string // "user:pass" the device requires from browsers
	NoAuth   bool   // the device under test was explicitly started without auth
	Logf     func(format string, args ...any)
}

// Relay is the conformance relay. Create with New, then call Run.
type Relay struct {
	opt    Options
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	CAPEM  []byte // the device must trust this for connect.D
	tlsCfg *tls.Config
	ln     net.Listener

	mu      sync.Mutex
	profile profile
	cur     *session
	changed chan struct{} // closed when cur changes
	lastErr error         // why the last device connection failed before a session started

	// Certificates: the first is short-lived so the device renews during the run; the renewal gets an
	// error reply, and later requests (after reconnects) get long-lived certificates.
	issued      int
	firstSerial *big.Int
	renewDue    time.Time
	renewal     chan struct{} // closed when the renewal request came
}

type session struct {
	s     *mux.Session
	hello mux.Hello
	id    string
	host  string
	csr   chan error // the result of the device's certificate request, if it sent one
}

// profile is one set of link conditions; the device reconnects between profiles.
type profile struct {
	name  string
	hello mux.Hello // what the relay declares
	chunk int       // split every write to the device into random pieces of at most this many bytes
	stall bool      // small socket buffers and pauses while reading from the device: back-pressure
	cases []tcase
}

func New(opt Options) (*Relay, error) {
	if opt.Domain == "" {
		opt.Domain = "test.local"
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	if opt.Auth == "" && !opt.NoAuth {
		return nil, errors.New("set Auth to the credentials the device requires, or NoAuth if it runs without (SPEC §8)")
	}
	r := &Relay{opt: opt, changed: make(chan struct{}), profile: profiles()[0], renewal: make(chan struct{})}
	if err := r.loadCA(); err != nil {
		return nil, err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	der, err := r.issue(&key.PublicKey, "connect."+opt.Domain, now.Add(-time.Hour), now.Add(30*24*time.Hour))
	if err != nil {
		return nil, err
	}
	r.tlsCfg = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, r.ca.Raw}, PrivateKey: key}},
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{mux.ALPN},
		MinVersion:   tls.VersionTLS12,
	}
	if r.ln, err = net.Listen("tcp", opt.Listen); err != nil {
		return nil, err
	}
	go r.serve()
	return r, nil
}

func (r *Relay) Addr() net.Addr { return r.ln.Addr() }
func (r *Relay) Close() error   { return r.ln.Close() }

// PairURL is the pairing link to give the device; any token is accepted.
func (r *Relay) PairURL() string {
	return "https://connect." + r.opt.Domain + "/pair/" + "conformanceconformanceconf"
}

func (r *Relay) loadCA() error {
	certPath, keyPath := filepath.Join(r.opt.StateDir, "ca.pem"), filepath.Join(r.opt.StateDir, "ca.key")
	if c, err := os.ReadFile(certPath); err == nil {
		k, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		cb, _ := pem.Decode(c)
		kb, _ := pem.Decode(k)
		if cb == nil || kb == nil {
			return fmt.Errorf("%s: bad PEM", r.opt.StateDir)
		}
		if r.ca, err = x509.ParseCertificate(cb.Bytes); err != nil {
			return err
		}
		if r.caKey, err = x509.ParseECPrivateKey(kb.Bytes); err != nil {
			return err
		}
		r.CAPEM = c
		return nil
	}
	r.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "Homereach conformance test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &r.caKey.PublicKey, r.caKey)
	if err != nil {
		return err
	}
	r.ca, _ = x509.ParseCertificate(der)
	r.CAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kder, _ := x509.MarshalECPrivateKey(r.caKey)
	if r.opt.StateDir == "" {
		return nil
	}
	if err := os.MkdirAll(r.opt.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, r.CAPEM, 0o644)
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func (r *Relay) issue(pub any, host string, from, to time.Time) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, r.ca, pub, r.caKey)
}

func (r *Relay) serve() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(c)
	}
}

func (r *Relay) fail(err error) {
	r.opt.Logf("device connection: %v", err)
	r.mu.Lock()
	r.lastErr = err
	r.mu.Unlock()
}

func (r *Relay) handle(raw net.Conn) {
	r.mu.Lock()
	p := r.profile
	r.mu.Unlock()
	// Small, but not below one loopback segment (64 KiB on Linux): a smaller receive window makes Linux TCP
	// wait on its 200 ms timers for every segment, which slows this link 20× and times out device handshakes.
	if tc, ok := raw.(*net.TCPConn); ok && p.stall {
		tc.SetReadBuffer(64 << 10)
		tc.SetWriteBuffer(64 << 10)
	}
	tc := tls.Server(&rough{Conn: raw, chunk: p.chunk, stall: p.stall}, r.tlsCfg)
	tc.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tc.Handshake(); err != nil {
		tc.Close()
		r.fail(fmt.Errorf("TLS handshake: %w", err))
		return
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != mux.ALPN {
		tc.Close()
		r.fail(fmt.Errorf("ALPN %q, want %q (SPEC §5)", cs.NegotiatedProtocol, mux.ALPN))
		return
	}
	id := relay.DeviceID(cs.PeerCertificates[0])
	h, err := mux.ReadHello(tc)
	if err != nil {
		mux.WriteGoAway(tc, mux.GoProtocol)
		tc.Close()
		r.fail(fmt.Errorf("device HELLO: %w (SPEC §5.2: window and max_streams > 0, max_frame ≥ %d)", err, mux.MinFrame))
		return
	}
	local := p.hello
	local.Hostname = id + "." + r.opt.Domain
	if err := mux.WriteHello(tc, local); err != nil {
		tc.Close()
		r.fail(err)
		return
	}
	tc.SetDeadline(time.Time{})
	s := &session{hello: h, id: id, host: local.Hostname, csr: make(chan error, 1)}
	s.s = mux.NewSession(tc, local, h, false, func(_ *mux.Session, b []byte) { r.onCtrl(s, b) })
	r.opt.Logf("device %s online (profile %s, HELLO %+v)", id, p.name, h)

	r.mu.Lock()
	old := r.cur
	r.cur = s
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
	if old != nil {
		old.s.GoAway(mux.GoReplaced)
	}
}

// waitSession returns a live session other than old, or why none came within d.
func (r *Relay) waitSession(old *session, d time.Duration) (*session, error) {
	timeout := time.After(d)
	for {
		r.mu.Lock()
		cur, changed := r.cur, r.changed
		r.mu.Unlock()
		if cur != nil && cur != old {
			select {
			case <-cur.s.Done():
			default:
				return cur, nil
			}
		}
		select {
		case <-changed:
		case <-timeout:
			r.mu.Lock()
			err := r.lastErr
			r.mu.Unlock()
			if err == nil {
				err = errors.New("the device did not connect")
			}
			return nil, fmt.Errorf("no device session within %s: %w", d, err)
		}
	}
}

func (r *Relay) onCtrl(s *session, b []byte) {
	var m struct {
		Op  string          `json:"op"`
		ID  json.RawMessage `json:"id"`
		CSR string          `json:"csr"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		r.opt.Logf("device sent a CTRL that is not JSON: %q", b)
		return
	}
	reply := func(v map[string]any) {
		v["id"] = m.ID
		b, _ := json.Marshal(v) // encoding/json escapes the PEM's newlines: the device must unescape them
		if err := s.s.WriteCtrl(b); err != nil {
			r.opt.Logf("CTRL reply: %v", err)
		}
	}
	switch m.Op {
	case "cert":
		r.mu.Lock()
		n := r.issued
		r.issued++
		r.mu.Unlock()
		if n == 1 { // the renewal of the short-lived first certificate
			reply(map[string]any{"op": "error", "code": "rate_limited", "msg": "conformance: renewal refused on purpose"})
			close(r.renewal)
			return
		}
		chain, err := r.sign(s.host, m.CSR, n == 0)
		select {
		case s.csr <- err:
		default:
		}
		if err != nil {
			reply(map[string]any{"op": "error", "code": "bad_csr", "msg": err.Error()})
			return
		}
		reply(map[string]any{"op": "cert", "chain": string(chain)})
	case "error": // the device answering our unknown op
	default:
		reply(map[string]any{"op": "error", "code": "unknown_op"})
	}
}

// sign checks a device CSR against SPEC §6 and returns a PEM chain (leaf, then the test CA).
// certLife is the lifetime of the device's first certificate: renewal is due after two thirds of it.
const certLife = 45 * time.Second

func (r *Relay) sign(host, b64 string, short bool) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("csr is not base64: %w", err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	if k, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("serve key must be ECDSA P-256")
	}
	if !slices.Equal(csr.DNSNames, []string{host}) || len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return nil, fmt.Errorf("CSR SANs %v, want exactly [%s]", csr.DNSNames, host)
	}
	now := time.Now()
	from, to := now.Add(-time.Hour), now.Add(90*24*time.Hour)
	if short {
		from, to = now.Add(-time.Second), now.Add(certLife-time.Second)
	}
	leaf, err := r.issue(csr.PublicKey, host, from, to)
	if err != nil {
		return nil, err
	}
	if short {
		c, _ := x509.ParseCertificate(leaf)
		r.mu.Lock()
		r.firstSerial, r.renewDue = c.SerialNumber, to.Add(-certLife/3)
		r.mu.Unlock()
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	return append(chain, r.CAPEM...), nil
}

// rough wraps the raw device connection to make the link harsh on purpose.
type rough struct {
	net.Conn
	chunk int
	stall bool
	read  int // only the session's read loop reads
}

func (c *rough) Write(p []byte) (int, error) {
	if c.chunk == 0 {
		return c.Conn.Write(p)
	}
	total := 0
	for len(p) > 0 { // TLS records split across TCP segments at random points
		k := min(len(p), 1+mrand.IntN(c.chunk))
		n, err := c.Conn.Write(p[:k])
		total += n
		if err != nil {
			return total, err
		}
		p = p[k:]
	}
	return total, nil
}

func (c *rough) Read(p []byte) (int, error) {
	if c.stall {
		if c.read >= 32<<10 { // the device's send buffer and queues fill up meanwhile
			c.read = 0
			time.Sleep(20 * time.Millisecond)
		}
		n, err := c.Conn.Read(p[:min(len(p), 2048)])
		c.read += n
		return n, err
	}
	return c.Conn.Read(p)
}
