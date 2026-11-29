package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// UseLetsEncrypt serves connect.<domain> with a Let's Encrypt certificate cached in dataDir/acme and
// renewed in memory (TLS-ALPN-01 on the relay's own listener, no port 80). Serve fetches it at startup so
// DNS or firewall problems show in the log at once. Call before Serve.
func (r *Relay) UseLetsEncrypt(dataDir, email string) {
	r.acmeMgr = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(filepath.Join(dataDir, "acme")),
		HostPolicy: autocert.HostWhitelist("connect." + r.domain),
		Email:      email,
	}
	r.UseACME(r.acmeMgr)
}

func (r *Relay) prewarmCert() {
	hello := &tls.ClientHelloInfo{
		ServerName:       "connect." + r.domain,
		CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SupportedCurves:  []tls.CurveID{tls.CurveP256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	if _, err := r.acmeMgr.GetCertificate(hello); err != nil {
		log.Printf("acme: %v", err)
	} else {
		log.Printf("acme: certificate ready for connect.%s", r.domain)
	}
}

// LetsEncryptAccount returns a Let's Encrypt issuer for device certificates (IssueDeviceCerts), with its
// own account key kept in path. Registration runs in the background so a CA outage never stops the relay.
func LetsEncryptAccount(path, email string) (*ACMEIssuer, error) {
	var key *ecdsa.PrivateKey
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM", path)
		}
		if key, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		der, _ := x509.MarshalECPrivateKey(key)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
	}
	c := &acme.Client{Key: key, DirectoryURL: acme.LetsEncryptURL, UserAgent: "homereach-relay"}
	go func() {
		acct := &acme.Account{}
		if email != "" {
			acct.Contact = []string{"mailto:" + email}
		}
		for wait := time.Minute; ; wait = min(2*wait, time.Hour) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, err := c.Register(ctx, acct, acme.AcceptTOS)
			cancel()
			if err == nil || err == acme.ErrAccountAlreadyExists {
				return
			}
			log.Printf("acme devices: register: %v (retrying in %s)", err, wait)
			time.Sleep(wait)
		}
	}()
	return NewACMEIssuer(c), nil
}
