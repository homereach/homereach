package conform

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/homereach/homereach/go/mux"
)

type Status string

const (
	Pass Status = "PASS"
	Fail Status = "FAIL"
	Skip Status = "SKIP"
)

type Result struct {
	Profile, Case, Spec string
	Status              Status
	Detail              string
	Took                time.Duration
}

type tcase struct {
	name, spec string
	run        func(r *Relay, s *session) (string, error)
}

type skip string

func (e skip) Error() string { return string(e) }

func profiles() []profile {
	all := []tcase{
		{"hello", "§5.2", caseHello},
		{"certificate", "§6", caseCert},
		{"browser TLS", "§8", caseServeTLS},
		{"resumption", "§8", caseResumption},
		{"auth", "§8", caseAuth},
		{"origin", "§8", caseOrigin},
		{"integrity", "§5.4", caseIntegrity},
		{"parallel", "§5.3", caseParallel},
		{"over max_streams", "§5.3", caseOverLimit},
		{"reset download", "§5.3", caseResetDownload},
		{"reset upload", "§5.3", caseResetUpload},
		{"unknown CTRL", "§6", caseUnknownCtrl},
	}
	load := []tcase{
		{"integrity", "§5.4", caseIntegrity},
		{"parallel", "§5.3", caseParallel},
		{"reset download", "§5.3", caseResetDownload},
	}
	return []profile{
		{name: "baseline", hello: mux.Hello{Window: 256 << 10, MaxStreams: 1024, MaxFrame: 16 << 10}, cases: all},
		// The smallest legal frames and a tiny window: the device waits on credit constantly.
		{name: "tight", hello: mux.Hello{Window: 2048, MaxStreams: 1024, MaxFrame: mux.MinFrame}, cases: load},
		// Records split across TCP segments, and a relay that reads slowly: the device's queues fill up.
		{name: "rough", hello: mux.Hello{Window: 256 << 10, MaxStreams: 1024, MaxFrame: 16 << 10}, chunk: 700, stall: true, cases: load},
	}
}

// Run waits up to firstWait for the device, runs every case under each profile (the device reconnects
// between profiles), and returns the results. onResult, if set, sees each one as it completes.
func (r *Relay) Run(firstWait time.Duration, onResult func(Result)) []Result {
	var out []Result
	add := func(p, c, spec string, t0 time.Time, detail string, err error) {
		res := Result{Profile: p, Case: c, Spec: spec, Status: Pass, Detail: detail, Took: time.Since(t0)}
		var sk skip
		switch {
		case errors.As(err, &sk):
			res.Status, res.Detail = Skip, sk.Error()
		case err != nil:
			res.Status, res.Detail = Fail, err.Error()
		}
		out = append(out, res)
		if onResult != nil {
			onResult(res)
		}
	}
	var s *session
	for i, p := range profiles() {
		r.mu.Lock()
		r.profile = p
		r.mu.Unlock()
		t0 := time.Now()
		var err error
		if i == 0 {
			s, err = r.waitSession(nil, firstWait)
			if err != nil {
				add(p.name, "connect", "§5", t0, "", err)
				return out
			}
		} else {
			old := s
			old.s.GoAway(mux.GoNormal)
			s, err = r.waitSession(old, 30*time.Second)
			add(p.name, "reconnect", "§5.5", t0, "new session after GOAWAY normal", err)
			if err != nil {
				return out
			}
		}
		for _, c := range p.cases {
			t0 := time.Now()
			detail, err := c.run(r, s)
			select {
			case <-s.s.Done():
				err = fmt.Errorf("session ended during the case: %v; %v", s.s.Err(), err)
				add(p.name, c.name, c.spec, t0, detail, err)
				if s, err = r.waitSession(s, 30*time.Second); err != nil {
					return out
				}
				continue
			default:
			}
			add(p.name, c.name, c.spec, t0, detail, err)
		}
	}
	return out
}

// --- browser side ---

var bigBody = func() []byte {
	b := make([]byte, 1<<20)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}()

func (r *Relay) browse(s *session, beyond bool, cfg *tls.Config) (*tls.Conn, *mux.Stream, error) {
	meta := []byte(`{"remote":"198.51.100.7:40000"}`)
	var st *mux.Stream
	var err error
	if beyond {
		st, err = s.s.OpenBeyondLimit(meta)
	} else {
		st, err = s.s.Open(meta)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open stream: %w", err)
	}
	if cfg == nil {
		cfg = &tls.Config{}
	}
	cfg.ServerName, cfg.NextProtos, cfg.InsecureSkipVerify = s.host, []string{"http/1.1"}, true // trust is checked by the certificate case
	tc := tls.Client(st, cfg)
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tc.Handshake(); err != nil {
		st.Close()
		return nil, nil, fmt.Errorf("browser TLS handshake: %w", err)
	}
	tc.SetDeadline(time.Time{})
	return tc, st, nil
}

func (r *Relay) auth() []string {
	if r.opt.Auth == "" {
		return nil
	}
	return []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(r.opt.Auth))}
}

func request(s *session, method, path string, bodyLen int, hdr []string) []byte {
	var h strings.Builder
	fmt.Fprintf(&h, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, path, s.host)
	if method != "GET" {
		fmt.Fprintf(&h, "Content-Length: %d\r\n", bodyLen)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		fmt.Fprintf(&h, "%s: %s\r\n", hdr[i], hdr[i+1])
	}
	h.WriteString("\r\n")
	return []byte(h.String())
}

type response struct {
	status int
	body   []byte
}

// fetch makes one request on a new stream and checks the stream ends after the response.
func (r *Relay) fetch(s *session, cfg *tls.Config, method, path string, body []byte, hdr ...string) (*response, error) {
	tc, st, err := r.browse(s, false, cfg)
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(90 * time.Second))
	go tc.Write(append(request(s, method, path, len(body), hdr), body...)) // concurrent: a device may answer before reading it all
	br := bufio.NewReader(tc)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading response: %w", method, path, err)
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading body after %d bytes: %w", method, path, len(b), err)
	}
	// We asked for Connection: close. The relay frees the device's stream slot on the mux FIN or RST, not
	// on TLS close_notify: a device whose FIN gets lost stops answering once its few slots are held.
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := br.Read(make([]byte, 1)); n > 0 {
		return nil, fmt.Errorf("%s %s: bytes after the response", method, path)
	}
	st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, st); errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, fmt.Errorf("%s %s: no FIN or RST on the stream within 5 s of the response", method, path)
	}
	return &response{res.StatusCode, b}, nil
}

func (r *Relay) get200(s *session, method, path string, body, want []byte) error {
	res, err := r.fetch(s, nil, method, path, body, r.auth()...)
	if err != nil {
		return err
	}
	if res.status != 200 {
		return fmt.Errorf("%s %s: status %d, want 200", method, path, res.status)
	}
	if !bytes.Equal(res.body, want) {
		at := 0
		for at < min(len(res.body), len(want)) && res.body[at] == want[at] {
			at++
		}
		return fmt.Errorf("%s %s: CORRUPT: got %d bytes, want %d, first difference at byte %d", method, path, len(res.body), len(want), at)
	}
	return nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func (r *Relay) servedLeaf(s *session) (*tls.ConnectionState, error) {
	tc, _, err := r.browse(s, false, nil)
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	cs := tc.ConnectionState()
	return &cs, nil
}

func (r *Relay) fromCA(cs *tls.ConnectionState, host string) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(r.ca)
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
	return err
}

// --- cases ---

func caseHello(r *Relay, s *session) (string, error) {
	h := s.hello
	if h.TLS != "" && h.TLS != "device" {
		return "", fmt.Errorf(`tls %q: hosted relays only accept "device" passthrough (§7)`, h.TLS)
	}
	return fmt.Sprintf("window %d, max_streams %d, max_frame %d, sw %q", h.Window, h.MaxStreams, h.MaxFrame, h.SW), nil
}

func caseCert(r *Relay, s *session) (string, error) {
	if cs, err := r.servedLeaf(s); err != nil {
		return "", err
	} else if r.fromCA(cs, s.host) == nil {
		return "already serves a certificate from this test CA (earlier run)", nil
	}
	select {
	case err := <-s.csr:
		if err != nil {
			return "", fmt.Errorf("certificate request rejected: %v", err)
		}
	case <-time.After(15 * time.Second):
		return "", errors.New("no certificate request within 15 s, and the served certificate is not from this relay (start the device with fresh state)")
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if cs, err := r.servedLeaf(s); err == nil && r.fromCA(cs, s.host) == nil {
			return "CSR valid; the device serves the issued chain", nil
		}
	}
	return "", errors.New("the chain was sent, but the device still serves another certificate after 10 s (the reply is JSON with escaped newlines)")
}

func caseServeTLS(r *Relay, s *session) (string, error) {
	cs, err := r.servedLeaf(s)
	if err != nil {
		return "", err
	}
	leaf := cs.PeerCertificates[0]
	if k, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return "", errors.New("serve certificate key is not ECDSA P-256")
	}
	if err := leaf.VerifyHostname(s.host); err != nil {
		return "", err
	}
	if cs.NegotiatedProtocol != "http/1.1" {
		return "", fmt.Errorf("ALPN %q, want http/1.1", cs.NegotiatedProtocol)
	}
	return fmt.Sprintf("%s, %s, ALPN http/1.1", tls.VersionName(cs.Version), tls.CipherSuiteName(cs.CipherSuite)), nil
}

func caseResumption(r *Relay, s *session) (string, error) {
	cfg := &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	// A full request first: TLS 1.3 tickets arrive after the handshake.
	if _, err := r.fetch(s, cfg, "GET", "/", nil, r.auth()...); err != nil {
		return "", err
	}
	tc, _, err := r.browse(s, false, cfg)
	if err != nil {
		return "", err
	}
	defer tc.Close()
	if !tc.ConnectionState().DidResume {
		return "", errors.New("second handshake did not resume: enable session tickets, they make the extra handshakes of small devices cheap")
	}
	return "resumed", nil
}

func caseAuth(r *Relay, s *session) (string, error) {
	if r.opt.NoAuth {
		return "", skip("device started with auth explicitly disabled")
	}
	res, err := r.fetch(s, nil, "GET", "/big", nil)
	if err != nil {
		return "", err
	}
	if res.status != 401 {
		return "", fmt.Errorf("status %d without credentials, want 401: the target must not be exposed unauthenticated by default", res.status)
	}
	res, err = r.fetch(s, nil, "GET", "/big", nil, "Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("conform:wrong")))
	if err != nil {
		return "", err
	}
	if res.status != 401 {
		return "", fmt.Errorf("status %d with wrong credentials, want 401", res.status)
	}
	return "401 without and with wrong credentials", nil
}

func caseOrigin(r *Relay, s *session) (string, error) {
	res, err := r.fetch(s, nil, "POST", "/mirror", []byte("x"), append(r.auth(), "Origin", "https://evil.example")...)
	if err != nil {
		return "", err
	}
	if res.status < 400 || res.status > 499 {
		return "", fmt.Errorf("cross-origin POST got %d, want it rejected (4xx): other devices under D are same-site", res.status)
	}
	got, err := r.fetch(s, nil, "POST", "/mirror", []byte("x"), append(r.auth(), "Origin", "https://"+s.host)...)
	if err != nil {
		return "", err
	}
	if got.status != 200 {
		return "", fmt.Errorf("same-origin POST got %d, want 200", got.status)
	}
	return fmt.Sprintf("cross-origin POST %d, same-origin 200", res.status), nil
}

var mirrorSizes = []int{0, 1, 1000, 8191, 8192, 8193, 16384, 65537, 300_000, 1 << 20}

func caseIntegrity(r *Relay, s *session) (string, error) {
	for range 2 {
		if err := r.get200(s, "GET", "/big", nil, bigBody); err != nil {
			return "", err
		}
	}
	for _, n := range mirrorSizes {
		b := randBytes(n)
		if err := r.get200(s, "POST", "/mirror", b, b); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("2 × 1 MiB down, %d uploads of 0 B to 1 MiB mirrored, all intact", len(mirrorSizes)), nil
}

func caseParallel(r *Relay, s *session) (string, error) {
	n := min(int(s.hello.MaxStreams), 8)
	const each = 4
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for w := range n {
		wg.Go(func() {
			for i := range each {
				var err error
				if (w+i)%2 == 0 {
					err = r.get200(s, "GET", "/big", nil, bigBody)
				} else {
					b := randBytes(256<<10 + w*1000 + i)
					err = r.get200(s, "POST", "/mirror", b, b)
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return "", err
	}
	return fmt.Sprintf("%d streams at once, %d requests intact", n, n*each), nil
}

func caseOverLimit(r *Relay, s *session) (string, error) {
	m := int(s.hello.MaxStreams)
	if m > 64 {
		return "", skip(fmt.Sprintf("max_streams %d: too many to fill", m))
	}
	meta := []byte(`{"remote":"198.51.100.8:40000"}`)
	var held []*mux.Stream
	defer func() {
		for _, st := range held {
			st.Close()
		}
	}()
	for range m {
		st, err := s.s.Open(meta)
		if err != nil {
			return "", err
		}
		held = append(held, st)
	}
	time.Sleep(300 * time.Millisecond)
	extra, err := s.s.OpenBeyondLimit(meta)
	if err != nil {
		return "", err
	}
	held = append(held, extra)
	extra.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); !errors.Is(err, mux.ErrReset) {
		return "", fmt.Errorf("stream %d of max_streams %d was not reset (read: %v): the device must RST it", m+1, m, err)
	}
	for _, st := range held {
		st.Close()
	}
	held = nil
	if err := r.get200(s, "GET", "/big", nil, bigBody); err != nil {
		return "", fmt.Errorf("after closing the held streams: %w", err)
	}
	return fmt.Sprintf("stream %d reset; slots freed after the held ones closed", m+1), nil
}

func (r *Relay) aborted(s *session, upload bool) (string, error) {
	n := min(int(s.hello.MaxStreams), 8) + 1 // more than the device has slots: a leaked slot shows
	for i := range n {
		tc, st, err := r.browse(s, false, nil)
		if err != nil {
			return "", fmt.Errorf("after %d aborted streams: %w", i, err)
		}
		tc.SetDeadline(time.Now().Add(30 * time.Second))
		if upload {
			_, err = tc.Write(append(request(s, "POST", "/mirror", 1<<20, r.auth()), randBytes(100<<10)...))
		} else {
			if _, err = tc.Write(request(s, "GET", "/big", 0, r.auth())); err == nil {
				_, err = io.ReadFull(tc, make([]byte, 64<<10))
			}
		}
		st.Close() // RST: the browser vanished mid-transfer
		if err != nil {
			return "", fmt.Errorf("stream %d before the abort: %w", i+1, err)
		}
	}
	if err := r.get200(s, "GET", "/big", nil, bigBody); err != nil {
		return "", fmt.Errorf("after %d aborted streams: %w", n, err)
	}
	return fmt.Sprintf("%d streams reset mid-transfer, then served intact", n), nil
}

func caseResetDownload(r *Relay, s *session) (string, error) { return r.aborted(s, false) }
func caseResetUpload(r *Relay, s *session) (string, error)   { return r.aborted(s, true) }

func caseUnknownCtrl(r *Relay, s *session) (string, error) {
	if err := s.s.WriteCtrl([]byte(`{"op":"x-conformance-unknown","id":4242}`)); err != nil {
		return "", err
	}
	time.Sleep(time.Second)
	select {
	case <-s.s.Done():
		return "", fmt.Errorf("the device ended the session: an unknown op must never be fatal (%v)", s.s.Err())
	default:
	}
	if err := r.get200(s, "GET", "/big", nil, bigBody); err != nil {
		return "", err
	}
	return "ignored, session intact", nil
}
