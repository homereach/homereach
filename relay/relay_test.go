package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/homereach/homereach/mux"
)

func selfSigned(t *testing.T, dns string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if dns != "" {
		tmpl.DNSNames = []string{dns}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

func pool(c *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

// startRelay serves a relay for test.local on a free port; setup, if set, runs before Serve.
func startRelay(t *testing.T, setup func(*Relay)) (*Relay, *FileStore, string, *x509.CertPool) {
	cert, leaf := selfSigned(t, "connect.test.local")
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, cert)
	if setup != nil {
		setup(r)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.Serve(ln)
	return r, store, ln.Addr().String(), pool(leaf)
}

func dialDevice(addr string, roots *x509.CertPool, ident tls.Certificate, h mux.Hello) (*tls.Conn, mux.Hello, error) {
	c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "connect.test.local", RootCAs: roots, Certificates: []tls.Certificate{ident}, NextProtos: []string{mux.ALPN}})
	if err != nil {
		return nil, mux.Hello{}, err
	}
	if err := mux.WriteHello(c, h); err != nil {
		return nil, mux.Hello{}, err
	}
	peer, err := mux.ReadHello(c)
	return c, peer, err
}

// A paired device serves HTTPS through the relay; 1 MiB each way exercises the small device window.
func TestEndToEnd(t *testing.T) {
	r, store, addr, roots := startRelay(t, nil)
	ident, identLeaf := selfSigned(t, "")
	id := DeviceID(identLeaf)
	tok, err := store.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	devHello := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192, TLS: "device", Pair: tok}
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordSizer{Conn: raw}
	c := tls.Client(rec, &tls.Config{ServerName: "connect.test.local", RootCAs: roots, Certificates: []tls.Certificate{ident}, NextProtos: []string{mux.ALPN}})
	if err := mux.WriteHello(c, devHello); err != nil {
		t.Fatal(err)
	}
	relayHello, err := mux.ReadHello(c)
	if err != nil {
		t.Fatal(err)
	}
	if relayHello.Hostname != id+".test.local" {
		t.Fatalf("hostname %q", relayHello.Hostname)
	}
	s := mux.NewSession(c, devHello, relayHello, true, nil)
	defer s.Close()

	serveCert, serveLeaf := selfSigned(t, id+".test.local")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		w.Write(b)
	})}
	go srv.Serve(tls.NewListener(s, &tls.Config{Certificates: []tls.Certificate{serveCert}}))

	for i := 0; !r.online(id); i++ { // relay registers the session just after sending its HELLO
		if i > 200 {
			t.Fatal("session never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool(serveLeaf)},
	}}
	body := bytes.Repeat([]byte("homereach"), 1<<17)
	for range 2 {
		resp, err := client.Post("https://"+id+".test.local/", "application/octet-stream", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("echo mismatch: %d bytes, err %v", len(got), err)
		}
	}

	// SPEC §5.1: the relay never sends a TLS record larger than one frame of the device's max_frame,
	// so the device can size its input buffer to max_frame instead of 16 KB.
	const tls13Overhead = 1 + 16 // inner content type + AEAD tag
	if limit := 12 + int(devHello.MaxFrame) + tls13Overhead; rec.maxApp() > limit {
		t.Fatalf("relay sent a %d-byte TLS record, device max_frame allows %d", rec.maxApp(), limit)
	}
	if rec.maxApp() < int(devHello.MaxFrame) {
		t.Fatalf("largest record %d bytes: the 1 MiB transfer should have filled frames", rec.maxApp())
	}
}

// recordSizer watches the TLS records arriving on a connection and remembers the largest application-data one.
type recordSizer struct {
	net.Conn
	mu   sync.Mutex
	hdr  []byte
	left int
	max  int
}

func (r *recordSizer) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.mu.Lock()
	defer r.mu.Unlock()
	for b := p[:n]; len(b) > 0; {
		if r.left > 0 {
			k := min(r.left, len(b))
			r.left -= k
			b = b[k:]
			continue
		}
		k := min(5-len(r.hdr), len(b))
		r.hdr = append(r.hdr, b[:k]...)
		b = b[k:]
		if len(r.hdr) == 5 {
			r.left = int(r.hdr[3])<<8 | int(r.hdr[4])
			if r.hdr[0] == 23 { // application_data
				r.max = max(r.max, r.left)
			}
			r.hdr = r.hdr[:0]
		}
	}
	return n, err
}

func (r *recordSizer) maxApp() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.max
}

// Unknown devices need a token, and a token works once.
func TestPairingRules(t *testing.T) {
	_, store, addr, roots := startRelay(t, nil)
	h := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192}

	a, _ := selfSigned(t, "")
	if _, _, err := dialDevice(addr, roots, a, h); err == nil {
		t.Fatal("unpaired device without token was accepted")
	}

	tok, _ := store.NewToken()
	h.Pair = tok
	c, _, err := dialDevice(addr, roots, a, h)
	if err != nil {
		t.Fatalf("pairing failed: %v", err)
	}
	c.Close()

	b, _ := selfSigned(t, "")
	if _, _, err := dialDevice(addr, roots, b, h); err == nil {
		t.Fatal("token was accepted twice")
	}

	h.Pair = ""
	c, _, err = dialDevice(addr, roots, a, h)
	if err != nil {
		t.Fatalf("paired device rejected on reconnect: %v", err)
	}
	c.Close()
}

// A browser opening a pairing link gets an explanation page, not a TLS error, and the token survives.
func TestBrowserOnConnect(t *testing.T) {
	_, store, addr, roots := startRelay(t, nil)
	tok, _ := store.NewToken()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	resp, err := client.Get("https://connect.test.local/pair/" + tok)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("Homereach relay")) {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	for accept, want := range map[string]string{"": `lang="en"`, "fr-FR,fr;q=0.9,en;q=0.8": `lang="fr"`, "de-DE": `lang="en"`, "de,fr;q=0.5": `lang="fr"`} {
		req, _ := http.NewRequest("GET", "https://connect.test.local/", nil)
		req.Header.Set("Accept-Language", accept)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !bytes.Contains(body, []byte(want)) {
			t.Errorf("Accept-Language %q: page is not %s", accept, want)
		}
	}
	if ok, _ := store.ConsumeToken(context.Background(), tok); !ok {
		t.Fatal("opening the link in a browser consumed the token")
	}
}

type brokenStore struct{}

func (brokenStore) Known(context.Context, string) (bool, error) { return false, errors.New("db down") }
func (brokenStore) ConsumeToken(context.Context, string) (bool, error) {
	return false, errors.New("db down")
}
func (brokenStore) AddDevice(context.Context, string) error        { return errors.New("db down") }
func (brokenStore) RemoveDevice(context.Context, string) error     { return errors.New("db down") }
func (brokenStore) SaveCert(context.Context, string, []byte) error { return errors.New("db down") }
func (brokenStore) UnpairedCerts(context.Context) (map[string][]byte, error) {
	return nil, errors.New("db down")
}
func (brokenStore) Cert(context.Context, string) ([]byte, error) { return nil, errors.New("db down") }
func (brokenStore) DropCert(context.Context, string) error       { return errors.New("db down") }

// A store outage tells the device to retry (internal), never that it is unauthorized,
// which would make it give up and require pairing again.
func TestStoreErrorIsNotUnauthorized(t *testing.T) {
	cert, leaf := selfSigned(t, "connect.test.local")
	r := New("test.local", brokenStore{}, cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)

	ident, _ := selfSigned(t, "")
	_, _, err = dialDevice(ln.Addr().String(), pool(leaf), ident, mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192})
	var ga mux.GoAwayError
	if !errors.As(err, &ga) || ga.Code != mux.GoInternal {
		t.Fatalf("got %v, want GOAWAY internal", err)
	}
}

// The ALPN string is wire protocol (SPEC §5); both sides using the same wrong constant would pass every other test.
func TestALPNMatchesSpec(t *testing.T) {
	if mux.ALPN != "homereach/1" {
		t.Fatalf("ALPN %q, SPEC says homereach/1", mux.ALPN)
	}
}

// Device IDs become file paths in FileStore; anything not shaped like DeviceID is refused.
func TestFileStoreRejectsBadIDs(t *testing.T) {
	s := NewFileStore(t.TempDir())
	ctx := context.Background()
	for _, id := range []string{"", "../../etc/passwd", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abc", "aaaaaaaaaaaaaaaaaaaaaaaaa1", "aaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if s.AddDevice(ctx, id) == nil {
			t.Errorf("AddDevice(%q) accepted", id)
		}
		if ok, _ := s.Known(ctx, id); ok {
			t.Errorf("Known(%q) = true", id)
		}
	}
	good := "aaaaaaaaaaaaaaaaaaaaaaaaa2"
	if err := s.AddDevice(ctx, good); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Known(ctx, good); !ok || err != nil {
		t.Fatalf("Known(%q) = %v, %v", good, ok, err)
	}
}

// Unpairing a device ends its live session with GOAWAY unauthorized, so it stops reconnecting.
func TestUnpairDisconnects(t *testing.T) {
	cert, leaf := selfSigned(t, "connect.test.local")
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, cert)
	r.recheck = 20 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)

	tok, _ := store.NewToken()
	ident, identLeaf := selfSigned(t, "")
	local := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192, Pair: tok}
	c, peer, err := dialDevice(ln.Addr().String(), pool(leaf), ident, local)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, local, peer, true, nil)
	defer s.Close()

	if err := store.RemoveDevice(context.Background(), DeviceID(identLeaf)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("session still up after unpairing")
	}
	var ga mux.GoAwayError
	if !errors.As(s.Err(), &ga) || ga.Code != mux.GoUnauthorized {
		t.Fatalf("session ended with %v, want GOAWAY unauthorized", s.Err())
	}
	if store.RemoveDevice(context.Background(), DeviceID(identLeaf)) == nil {
		t.Fatal("removing an unpaired device succeeded")
	}
}

// Hostnames that are neither connect.D nor a device reach HandleOther with the ClientHello replayed,
// so it can terminate TLS itself.
func TestHandleOther(t *testing.T) {
	cert, _ := selfSigned(t, "connect.test.local")
	r := New("test.local", NewFileStore(t.TempDir()), cert)
	other, otherLeaf := selfSigned(t, "app.example.dev")
	got := make(chan string, 1)
	r.HandleOther = func(sni string, c net.Conn) {
		got <- sni
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{other}})
		tc.Handshake()
		tc.Write([]byte("hi"))
		tc.Close()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)

	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "app.example.dev", RootCAs: pool(otherLeaf)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b, _ := io.ReadAll(c)
	if string(b) != "hi" || <-got != "app.example.dev" {
		t.Fatalf("got %q", b)
	}
}
