package device

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/homereach/homereach/mux"
)

type ctrlReply struct {
	Op    string `json:"op"`
	ID    int    `json:"id"`
	Chain string `json:"chain"`
	Code  string `json:"code"`
	Msg   string `json:"msg"`
}

var errUnsupported = errors.New("relay does not issue device certificates")

// keepCert gets a public certificate from the relay when the current one is self-signed or has less
// than a third of its lifetime left (SPEC §6), and swaps it in without dropping connections.
func keepCert(s *mux.Session, path, host string, cur *atomic.Pointer[tls.Certificate], replies <-chan ctrlReply, onPublic func(string)) {
	public := func() {
		if onPublic != nil {
			onPublic(host)
			onPublic = nil // once per session
		}
	}
	for id := 1; ; id++ {
		wait := 12 * time.Hour
		need := needsCert(cur.Load().Leaf)
		if need {
			c, err := requestCert(s, id, host, cur.Load(), replies)
			if err == nil {
				err = saveCert(path, c)
			}
			switch {
			case errors.Is(err, errUnsupported):
				log.Printf("certificate: the relay does not issue certificates; https://%s keeps a self-signed one, so browsers warn", host)
				return
			case err != nil:
				log.Printf("certificate: %v", err)
				wait = time.Hour
			default:
				cur.Store(c)
				log.Printf("certificate: public certificate for %s installed, valid until %s", host, c.Leaf.NotAfter.Format(time.DateOnly))
				need = false
			}
		}
		if !need {
			public()
			// Wake at the renewal point, so short-lived certificates renew in time too.
			wait = min(wait, max(time.Until(renewAt(cur.Load().Leaf)), time.Second))
		}
		select {
		case <-s.Done():
			return
		case <-time.After(wait):
		}
	}
}

func needsCert(leaf *x509.Certificate) bool {
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return true // self-signed
	}
	return !time.Now().Before(renewAt(leaf))
}

// renewAt is when a third of the certificate's lifetime is left (SPEC §6).
func renewAt(leaf *x509.Certificate) time.Time {
	return leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
}

// requestCert sends a CSR for the current serve key, so the key never leaves the device.
func requestCert(s *mux.Session, id int, host string, cur *tls.Certificate, replies <-chan ctrlReply) (*tls.Certificate, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{host}}, cur.PrivateKey)
	if err != nil {
		return nil, err
	}
	req, _ := json.Marshal(map[string]any{"op": "cert", "id": id, "csr": base64.StdEncoding.EncodeToString(csr)})
	if err := s.WriteCtrl(req); err != nil {
		return nil, err
	}
	timeout := time.After(4 * time.Minute) // the relay's CA order can take a while
	for {
		select {
		case <-s.Done():
			return nil, errors.New("session closed while waiting for certificate")
		case <-timeout:
			return nil, errors.New("no certificate reply from relay")
		case m := <-replies:
			if m.ID != id {
				continue
			}
			if m.Op == "error" {
				if m.Code == "unsupported" {
					return nil, errUnsupported
				}
				return nil, fmt.Errorf("relay: %s: %s", m.Code, m.Msg)
			}
			keyDER, err := x509.MarshalPKCS8PrivateKey(cur.PrivateKey)
			if err != nil {
				return nil, err
			}
			c, err := tls.X509KeyPair([]byte(m.Chain), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
			if err != nil {
				return nil, fmt.Errorf("relay sent an unusable chain: %w", err)
			}
			if !slices.Contains(c.Leaf.DNSNames, host) {
				return nil, fmt.Errorf("relay sent a certificate for %v, want %s", c.Leaf.DNSNames, host)
			}
			return &c, nil
		}
	}
}

// saveCert replaces path atomically, so a crash never leaves a serve.pem without its key.
func saveCert(path string, c *tls.Certificate) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	for _, der := range c.Certificate {
		pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
