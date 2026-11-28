package relay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"homereach/mux"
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

func startRelay(t *testing.T) (*Relay, string, *x509.CertPool) {
	cert, leaf := selfSigned(t, "connect.test.local")
	r := New("test.local", t.TempDir(), cert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.Serve(ln)
	return r, ln.Addr().String(), pool(leaf)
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
	r, addr, roots := startRelay(t)
	ident, identLeaf := selfSigned(t, "")
	id := DeviceID(identLeaf)
	tok, err := r.NewToken()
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
	r, addr, roots := startRelay(t)
	h := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 4096}

	a, _ := selfSigned(t, "")
	if _, _, err := dialDevice(addr, roots, a, h); err == nil {
		t.Fatal("unpaired device without token was accepted")
	}

	tok, _ := r.NewToken()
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
	r, addr, roots := startRelay(t)
	tok, _ := r.NewToken()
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
	if !r.consumeToken(tok) {
		t.Fatal("opening the link in a browser consumed the token")
	}
}
