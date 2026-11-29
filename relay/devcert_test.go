package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"

	"golang.org/x/crypto/acme"
)

func TestCheckCSR(t *testing.T) {
	const name = "abc.test.local"
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	csr := func(key any, tmpl x509.CertificateRequest) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	if err := checkCSR(csr(p256, x509.CertificateRequest{DNSNames: []string{name}}), name); err != nil {
		t.Fatalf("valid CSR rejected: %v", err)
	}
	bad := map[string][]byte{
		"other device": csr(p256, x509.CertificateRequest{DNSNames: []string{"xyz.test.local"}}),
		"extra name":   csr(p256, x509.CertificateRequest{DNSNames: []string{name, "connect.test.local"}}),
		"wildcard":     csr(p256, x509.CertificateRequest{DNSNames: []string{"*.test.local"}}),
		"no name":      csr(p256, x509.CertificateRequest{}),
		"other CN":     csr(p256, x509.CertificateRequest{DNSNames: []string{name}, Subject: pkix.Name{CommonName: "connect.test.local"}}),
		"email":        csr(p256, x509.CertificateRequest{DNSNames: []string{name}, EmailAddresses: []string{"a@b.c"}}),
		"P-384 key":    csr(p384, x509.CertificateRequest{DNSNames: []string{name}}),
		"RSA key":      csr(rsaKey, x509.CertificateRequest{DNSNames: []string{name}}),
		"garbage":      []byte("not a csr"),
	}
	for what, der := range bad {
		if checkCSR(der, name) == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

// acme-tls/1 to a device name is answered by the relay only while an order is pending, and never
// reaches the device (TestEndToEnd covers ordinary passthrough).
func TestChallengeRouting(t *testing.T) {
	const dev = "aaaaaaaaaaaaaaaaaaaaaaaaaa.test.local"
	r := New("test.local", NewFileStore(t.TempDir()), tls.Certificate{})
	ca := NewACMEIssuer(nil)
	r.IssueDeviceCerts(ca)
	pending, leaf := selfSigned(t, dev)
	ca.setChallenge(dev, &pending)
	dial := func(name string) (*x509.Certificate, error) {
		client, server := pipeConns(t)
		go r.handle(server)
		tc := tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{acme.ALPNProto}})
		defer tc.Close()
		if err := tc.Handshake(); err != nil {
			return nil, err
		}
		return tc.ConnectionState().PeerCertificates[0], nil
	}
	got, err := dial(dev)
	if err != nil || !got.Equal(leaf) {
		t.Fatalf("pending challenge not served: %v", err)
	}
	if _, err := dial("bbbbbbbbbbbbbbbbbbbbbbbbbb.test.local"); err == nil {
		t.Fatal("acme-tls/1 handshake for a name with no pending order succeeded")
	}
	ca.setChallenge(dev, nil)
	if _, err := dial(dev); err == nil {
		t.Fatal("challenge still served after the order finished")
	}
}

func pipeConns(t *testing.T) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}
