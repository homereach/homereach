// Package relay is the Homereach relay (SPEC.md): SNI passthrough to devices, mTLS control sessions on connect.<domain>.
package relay

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"homereach/mux"
)

const tokenTTL = 15 * time.Minute

var (
	b32     = base32.StdEncoding.WithPadding(base32.NoPadding)
	tokenRe = regexp.MustCompile(`^[a-z2-7]{26}$`)
)

type Relay struct {
	domain, dataDir string
	tlsCfg          *tls.Config // devices: mTLS, ALPN homereach/1
	webCfg          *tls.Config // browsers that open a pairing link
	acmeCfg         *tls.Config // the CA validating connect.D, set by UseACME

	mu       sync.Mutex
	sessions map[string]*mux.Session
}

// New makes a relay for domain; cert serves connect.<domain>. A zero cert is fine for NewToken only.
func New(domain, dataDir string, cert tls.Certificate) *Relay {
	r := &Relay{
		domain:   strings.ToLower(domain),
		dataDir:  dataDir,
		sessions: map[string]*mux.Session{},
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAnyClientCert, // identity = SPKI hash, no CA (SPEC §3)
			NextProtos:   []string{mux.ALPN},
			MinVersion:   tls.VersionTLS12,
		},
		webCfg: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12},
	}
	r.tlsCfg.GetConfigForClient = r.configFor
	return r
}

// configFor picks the connect.D config from the ClientHello, so browsers are never asked for a client cert.
func (r *Relay) configFor(h *tls.ClientHelloInfo) (*tls.Config, error) {
	switch {
	case slices.Contains(h.SupportedProtos, mux.ALPN):
		return nil, nil
	case r.acmeCfg != nil && slices.Contains(h.SupportedProtos, acme.ALPNProto):
		return r.acmeCfg, nil
	default:
		return r.webCfg, nil
	}
}

// UseACME serves connect.<domain> with a certificate from m instead of the static one.
// Validation is TLS-ALPN-01 on the same listener, so no port 80. Call before Serve.
func (r *Relay) UseACME(m *autocert.Manager) {
	for _, c := range []*tls.Config{r.tlsCfg, r.webCfg} {
		c.Certificates = nil
		c.GetCertificate = m.GetCertificate
	}
	// The CA's validator has no client cert, so it gets a config without mTLS; handleDevice then drops it on ALPN.
	r.acmeCfg = &tls.Config{GetCertificate: m.GetCertificate, NextProtos: []string{acme.ALPNProto}}
}

func (r *Relay) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go r.handle(c)
	}
}

func (r *Relay) online(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id] != nil
}

func (r *Relay) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	sni, pc, err := peekSNI(c)
	if err != nil {
		c.Close()
		return
	}
	if sni == "connect."+r.domain {
		r.handleDevice(pc)
		return
	}
	if id, ok := strings.CutSuffix(sni, "."+r.domain); ok && !strings.Contains(id, ".") {
		c.SetDeadline(time.Time{})
		r.handleBrowser(id, pc)
		return
	}
	c.Close()
}

func (r *Relay) handleBrowser(id string, c net.Conn) {
	r.mu.Lock()
	s := r.sessions[id]
	r.mu.Unlock()
	if s == nil {
		c.Close()
		return
	}
	meta, _ := json.Marshal(map[string]string{"remote": c.RemoteAddr().String()})
	st, err := s.Open(meta)
	if err != nil {
		c.Close()
		return
	}
	pipe(c, st)
}

func (r *Relay) handleDevice(c net.Conn) {
	tc := tls.Server(c, r.tlsCfg)
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return
	}
	cs := tc.ConnectionState()
	switch {
	case cs.NegotiatedProtocol == "http/1.1" || cs.NegotiatedProtocol == "":
		serveRelayPage(tc)
		return
	case cs.NegotiatedProtocol != mux.ALPN || len(cs.PeerCertificates) == 0:
		return
	}
	id := DeviceID(cs.PeerCertificates[0])
	h, err := mux.ReadHello(tc)
	if err != nil {
		return
	}
	// Only passthrough is implemented; "relay" TLS mode is refused (SPEC §7).
	authorized := h.TLS == "" || h.TLS == "device"
	if authorized && !r.known(id) {
		authorized = h.Pair != "" && r.consumeToken(h.Pair) && r.addDevice(id) == nil
	}
	if !authorized {
		mux.WriteGoAway(tc, mux.GoUnauthorized)
		return
	}
	local := mux.Hello{Window: 256 << 10, MaxStreams: 1024, MaxFrame: 16 << 10, Hostname: id + "." + r.domain}
	if err := mux.WriteHello(tc, local); err != nil {
		return
	}
	tc.SetDeadline(time.Time{})
	s := mux.NewSession(tc, local, h, false, r.onCtrl)

	r.mu.Lock()
	old := r.sessions[id]
	r.sessions[id] = s
	r.mu.Unlock()
	if old != nil {
		old.GoAway(mux.GoReplaced)
	}
	log.Printf("device %s online", id)
	<-s.Done()
	r.mu.Lock()
	if r.sessions[id] == s {
		delete(r.sessions, id)
	}
	r.mu.Unlock()
	log.Printf("device %s offline: %v", id, s.Err())
}

const relayPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Homereach relay</title>
<body style="font:17px/1.6 system-ui,sans-serif;max-width:36em;margin:4em auto;padding:0 1em">
<h1>Homereach relay</h1>
<p>This address is for devices, not browsers.</p>
<p>If you were given a pairing link, paste it into your device's <b>Reach via Homereach</b> field.
It works once and expires after 15 minutes.</p>
<p><a href="https://homereach.dev">homereach.dev</a></p>
`

// serveRelayPage answers one browser request on connect.D with a static explanation. It never touches pairing state.
func serveRelayPage(c net.Conn) {
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	body := relayPage
	if req.Method == http.MethodHead {
		body = ""
	}
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"+
		"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nReferrer-Policy: no-referrer\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(relayPage), body)
}

func (r *Relay) onCtrl(s *mux.Session, p []byte) {
	var m struct {
		Op string          `json:"op"`
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(p, &m) != nil {
		return
	}
	code := "unknown_op"
	if m.Op == "cert" {
		code = "unsupported" // shortcut: no ACME DNS-01 yet (SPEC §6); devices use self-signed serve certs until then
	}
	b, _ := json.Marshal(map[string]any{"op": "error", "id": m.ID, "code": code})
	s.WriteCtrl(b)
}

// pipe copies both ways between a browser connection and a stream, half-closing as each side finishes.
func pipe(c net.Conn, st *mux.Stream) {
	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(st, c)
		if err == nil {
			err = st.CloseWrite()
		}
		errc <- err
	}()
	go func() {
		_, err := io.Copy(c, st)
		if cw, ok := c.(interface{ CloseWrite() error }); ok && err == nil {
			err = cw.CloseWrite()
		}
		errc <- err
	}()
	if err := <-errc; err != nil {
		c.Close()
		st.Close()
	}
	<-errc
	c.Close()
	st.Close()
}

// DeviceID is the hostname label for a device identity certificate (SPEC §1).
func DeviceID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return strings.ToLower(b32.EncodeToString(sum[:]))[:26]
}

// State is plain files so the `pair` CLI and the server can share it without locking:
// data/tokens/<token> (mtime = issue time) and data/devices/<id>.

// NewToken issues a single-use pairing token.
func (r *Relay) NewToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := strings.ToLower(b32.EncodeToString(b[:]))
	dir := filepath.Join(r.dataDir, "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return tok, os.WriteFile(filepath.Join(dir, tok), nil, 0o600)
}

func (r *Relay) consumeToken(tok string) bool {
	if !tokenRe.MatchString(tok) { // untrusted input becomes a path
		return false
	}
	p := filepath.Join(r.dataDir, "tokens", tok)
	fi, err := os.Stat(p)
	if err != nil || os.Remove(p) != nil { // Remove fails if someone else consumed it first
		return false
	}
	return time.Since(fi.ModTime()) < tokenTTL
}

func (r *Relay) known(id string) bool {
	_, err := os.Stat(filepath.Join(r.dataDir, "devices", id))
	return err == nil
}

func (r *Relay) addDevice(id string) error {
	dir := filepath.Join(r.dataDir, "devices")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, id), nil, 0o600)
}

// peekSNI reads the TLS ClientHello without answering it, then hands back a conn that replays it.
func peekSNI(c net.Conn) (string, net.Conn, error) {
	var buf bytes.Buffer
	var sni string
	errPeeked := errors.New("peeked")
	tls.Server(readOnlyConn{c, io.TeeReader(c, &buf)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = h.ServerName
			return nil, errPeeked
		},
	}).Handshake()
	if sni == "" {
		return "", nil, errors.New("no SNI")
	}
	return strings.ToLower(sni), &prefixConn{c, io.MultiReader(&buf, c)}, nil
}

type readOnlyConn struct {
	net.Conn
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
