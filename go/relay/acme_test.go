package relay

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/homereach/homereach/go/mux"
)

// With UseACME, devices still get mTLS on connect.D (cert served from the autocert cache),
// and an acme-tls/1 client never reaches the device path.
func TestUseACME(t *testing.T) {
	cert, leaf := selfSigned(t, "connect.test.local")
	cache := t.TempDir()
	keyDER, _ := x509.MarshalECPrivateKey(cert.PrivateKey.(*ecdsa.PrivateKey))
	pemData := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...)
	if err := os.WriteFile(filepath.Join(cache, "connect.test.local"), pemData, 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewFileStore(t.TempDir())
	r := New("test.local", store, tls.Certificate{})
	r.UseACME(&autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(cache), HostPolicy: autocert.HostWhitelist("connect.test.local")})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)
	addr := ln.Addr().String()

	tok, _ := store.NewToken()
	ident, _ := selfSigned(t, "")
	c, peer, err := dialDevice(addr, pool(leaf), ident, mux.Hello{Window: 1 << 16, MaxStreams: 4, MaxFrame: 4096, TLS: "device", Pair: tok})
	if err != nil {
		t.Fatalf("device via ACME cert: %v", err)
	}
	c.Close()
	if peer.Hostname == "" {
		t.Fatal("no hostname from relay")
	}

	// No challenge is pending, so this handshake must fail rather than open a session.
	if c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: "connect.test.local", InsecureSkipVerify: true, NextProtos: []string{acme.ALPNProto}}); err == nil {
		c.Close()
		t.Fatal("acme-tls/1 handshake succeeded without a pending challenge")
	}
}
