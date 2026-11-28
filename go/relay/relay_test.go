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
	"testing"
	"time"

	"github.com/homereach/homereach/go/mux"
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

func startRelay(t *testing.T) (*Relay, *FileStore, string, *x509.CertPool) {
	cert, leaf := selfSigned(t, "connect.test.local")
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, cert)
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
	r, store, addr, roots := startRelay(t)
	ident, identLeaf := selfSigned(t, "")
	id := DeviceID(identLeaf)
	tok, err := store.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	devHello := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096, TLS: "device", Pair: tok}
	c, relayHello, err := dialDevice(addr, roots, ident, devHello)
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
}

// Unknown devices need a token, and a token works once.
func TestPairingRules(t *testing.T) {
	_, store, addr, roots := startRelay(t)
	h := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096}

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
	_, store, addr, roots := startRelay(t)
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
	if ok, _ := store.ConsumeToken(context.Background(), tok); !ok {
		t.Fatal("opening the link in a browser consumed the token")
	}
}

type brokenStore struct{}

func (brokenStore) Known(context.Context, string) (bool, error) { return false, errors.New("db down") }
func (brokenStore) ConsumeToken(context.Context, string) (bool, error) {
	return false, errors.New("db down")
}
func (brokenStore) AddDevice(context.Context, string) error { return errors.New("db down") }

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
	_, _, err = dialDevice(ln.Addr().String(), pool(leaf), ident, mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096})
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
	local := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096, Pair: tok}
	c, peer, err := dialDevice(ln.Addr().String(), pool(leaf), ident, local)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, local, peer, true, nil)
	defer s.Close()

	if err := store.RemoveDevice(DeviceID(identLeaf)); err != nil {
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
	if store.RemoveDevice(DeviceID(identLeaf)) == nil {
		t.Fatal("removing an unpaired device succeeded")
	}
}
