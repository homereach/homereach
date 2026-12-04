package relay

// Relay guarantees from SPEC.md, one test per rule, named by section.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/homereach/homereach/mux"
)

// pairedSession pairs a new device with the relay at addr and returns its session; CTRL replies go to ctrl.
func pairedSession(t *testing.T, addr string, roots *x509.CertPool, store *FileStore, ident tls.Certificate, ctrl chan map[string]any) *mux.Session {
	t.Helper()
	tok, _ := store.NewToken()
	local := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192, Pair: tok}
	c, peer, err := dialDevice(addr, roots, ident, local)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, local, peer, true, func(_ *mux.Session, p []byte) {
		var m map[string]any
		json.Unmarshal(p, &m)
		ctrl <- m
	})
	t.Cleanup(func() { s.Close() })
	return s
}

func waitOnline(t *testing.T, r *Relay, id string) {
	t.Helper()
	for i := 0; !r.online(id); i++ {
		if i > 200 {
			t.Fatal("device never online")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// §5: exactly one session per device; the new one replaces the old, which gets GOAWAY replaced.
func TestNewSessionReplacesOld(t *testing.T) {
	r, store, addr, roots := startRelay(t, nil)
	ident, leaf := selfSigned(t, "")
	first := pairedSession(t, addr, roots, store, ident, nil)
	waitOnline(t, r, DeviceID(leaf))

	h := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192}
	c, peer, err := dialDevice(addr, roots, ident, h)
	if err != nil {
		t.Fatal(err)
	}
	second := mux.NewSession(c, h, peer, true, nil)
	defer second.Close()

	select {
	case <-first.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("old session still up")
	}
	var ga mux.GoAwayError
	if !errors.As(first.Err(), &ga) || ga.Code != mux.GoReplaced {
		t.Fatalf("old session ended with %v, want GOAWAY replaced", first.Err())
	}
	time.Sleep(50 * time.Millisecond) // the old session's cleanup must not unregister the new one
	if !r.online(DeviceID(leaf)) {
		t.Fatal("device offline after being replaced by its own new session")
	}
}

// §5.2: a HELLO with max_frame below 8192 is a protocol error. §7: tls "relay" mode is refused.
func TestHelloRefusals(t *testing.T) {
	_, store, addr, roots := startRelay(t, nil)
	for name, tc := range map[string]struct {
		h    mux.Hello
		code uint32
	}{
		"max_frame 4096": {mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096}, mux.GoProtocol},
		"tls relay":      {mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192, TLS: "relay"}, mux.GoUnauthorized},
	} {
		tc.h.Pair, _ = store.NewToken()
		ident, _ := selfSigned(t, "")
		_, _, err := dialDevice(addr, roots, ident, tc.h)
		var ga mux.GoAwayError
		if !errors.As(err, &ga) || ga.Code != tc.code {
			t.Errorf("%s: got %v, want GOAWAY %d", name, err, tc.code)
		}
	}
}

// §6: every CTRL request gets a reply echoing its id, errors use the spec's codes, and none ends the session.
func TestCtrl(t *testing.T) {
	ident, leaf := selfSigned(t, "")
	id := DeviceID(leaf)
	serve, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{id + ".test.local"}}, serve)
	csr := base64.StdEncoding.EncodeToString(der)
	ctrl := make(chan map[string]any, 1)

	var s *mux.Session
	ask := func(req map[string]any, wantCode string) {
		t.Helper()
		b, _ := json.Marshal(req)
		if err := s.WriteCtrl(b); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-ctrl:
			if m["op"] != "error" || m["code"] != wantCode || m["id"] != req["id"] {
				t.Fatalf("%v: got %v, want error %s with id %v", req, m, wantCode, req["id"])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%v: no reply", req)
		}
	}
	_, store, addr, roots := startRelay(t, nil)
	s = pairedSession(t, addr, roots, store, ident, ctrl)
	ask(map[string]any{"op": "frobnicate", "id": 1.0}, "unknown_op")
	ask(map[string]any{"op": "cert", "id": 2.0, "csr": csr}, "unsupported") // no CA configured
	s.Close()

	r, store, addr, roots := startRelay(t, func(r *Relay) {
		r.IssueDeviceCerts(NewACMEIssuer(&acme.Client{Key: serve, DirectoryURL: "http://127.0.0.1:1/directory"})) // nothing listens there
	})
	s = pairedSession(t, addr, roots, store, ident, ctrl)
	ask(map[string]any{"op": "cert", "id": 3.0, "csr": "!!"}, "bad_csr")
	ask(map[string]any{"op": "cert", "id": 4.0, "csr": csr}, "ca_error")
	ask(map[string]any{"op": "cert", "id": 5.0, "csr": csr}, "ca_error") // a failed order does not count toward the cap

	r.mu.Lock()
	r.issuing[id] = true
	r.mu.Unlock()
	ask(map[string]any{"op": "cert", "id": 6.0, "csr": csr}, "busy")

	r.mu.Lock()
	delete(r.issuing, id)
	r.mu.Unlock()
	// The cap reads the certificate kept in the store, so it holds across relay restarts.
	store.SaveCert(context.Background(), id, issuedAgo(t, 47*time.Hour))
	ask(map[string]any{"op": "cert", "id": 7.0, "csr": csr}, "rate_limited")
	store.SaveCert(context.Background(), id, issuedAgo(t, 49*time.Hour))
	ask(map[string]any{"op": "cert", "id": 8.0, "csr": csr}, "ca_error") // past the cap: ordered again

	select {
	case <-s.Done():
		t.Fatalf("session ended: %v", s.Err())
	default:
	}
}

// §7: device names offline, unknown names and connections without SNI are closed before any TLS work.
func TestBrowserRouting(t *testing.T) {
	_, _, addr, _ := startRelay(t, nil)
	for _, name := range []string{"aaaaaaaaaaaaaaaaaaaaaaaaaa.test.local", "other.example", "aaaa.test.local", ""} {
		c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err == nil {
			c.Close()
			t.Errorf("%q: handshake succeeded", name)
		}
	}
}

// §4: pairing tokens are single use and expire after 15 minutes.
func TestTokenExpiry(t *testing.T) {
	s := NewFileStore(t.TempDir())
	ctx := context.Background()
	tok, _ := s.NewToken()
	old := time.Now().Add(-tokenTTL - time.Second)
	if err := os.Chtimes(filepath.Join(s.Dir, "tokens", tok), old, old); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeToken(ctx, tok); ok || err != nil {
		t.Fatalf("expired token accepted: %v %v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(s.Dir, "tokens", tok)); !os.IsNotExist(err) {
		t.Fatal("expired token left on disk")
	}
	if len(tok) != 26 { // 128 bits in base32
		t.Fatalf("token %q", tok)
	}
	if ok, _ := s.ConsumeToken(ctx, "../devices/x"); ok {
		t.Fatal("malformed token accepted")
	}
}

// issuedAgo returns a certificate whose NotBefore is d ago.
func issuedAgo(t *testing.T, d time.Duration) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-d), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
