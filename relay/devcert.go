package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// Device certificates (SPEC §6): the device sends a CSR for its serve key, the relay orders the
// certificate and answers the CA's TLS-ALPN-01 challenge for <id>.D itself, since it already sees
// the ClientHello of every connection to that name. The serve key never leaves the device.

// shortcut: in memory, so a relay restart resets it; move to Store when it matters for quota.
const reissueAfter = 48 * time.Hour // Let's Encrypt allows 5 certificates per exact name per 7 days (SPEC §6)

type certError struct{ code, msg string }

func (e *certError) Error() string { return e.code + ": " + e.msg }

// IssueDeviceCerts lets devices obtain public certificates through c, a registered ACME account.
// Call before Serve.
func (r *Relay) IssueDeviceCerts(c *acme.Client) { r.ca = c }

func (r *Relay) deviceCert(id, csrB64 string) (string, error) {
	if r.ca == nil {
		return "", &certError{"unsupported", "this relay does not issue device certificates"}
	}
	name := id + "." + r.domain
	der, err := base64.StdEncoding.DecodeString(csrB64)
	if err != nil {
		return "", &certError{"bad_csr", "csr is not base64"}
	}
	if err := checkCSR(der, name); err != nil {
		return "", &certError{"bad_csr", err.Error()}
	}

	r.mu.Lock()
	switch {
	case r.issuing[id]:
		r.mu.Unlock()
		return "", &certError{"busy", "an order for this device is already in progress"}
	case time.Since(r.issued[id]) < reissueAfter:
		r.mu.Unlock()
		return "", &certError{"rate_limited", fmt.Sprintf("one certificate per device per %s", reissueAfter)}
	}
	r.issuing[id] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.issuing, id)
		r.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	chain, err := r.order(ctx, name, der)
	if err != nil {
		return "", &certError{"ca_error", err.Error()}
	}
	// Kept for revocation on unpair (SPEC §4). Issued either way: a store error must not cost the device its cert.
	if err := r.store.SaveCert(ctx, id, chain[0]); err != nil {
		log.Printf("device %s: saving cert for revocation: %v", id, err)
	}
	var out strings.Builder
	for _, c := range chain {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: c})
	}
	return out.String(), nil
}

// checkCSR accepts only what SPEC §6 allows: a validly signed P-256 request for exactly name.
func checkCSR(der []byte, name string) error {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return err
	}
	if pk, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || pk.Curve != elliptic.P256() {
		return fmt.Errorf("key must be ECDSA P-256")
	}
	if len(csr.DNSNames) != 1 || csr.DNSNames[0] != name || len(csr.IPAddresses)+len(csr.EmailAddresses)+len(csr.URIs) > 0 {
		return fmt.Errorf("must name exactly %s", name)
	}
	if cn := csr.Subject.CommonName; cn != "" && cn != name {
		return fmt.Errorf("common name must be empty or %s", name)
	}
	return nil
}

func (r *Relay) order(ctx context.Context, name string, csr []byte) ([][]byte, error) {
	o, err := r.ca.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return nil, err
	}
	for _, u := range o.AuthzURLs {
		z, err := r.ca.GetAuthorization(ctx, u)
		if err != nil {
			return nil, err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "tls-alpn-01" {
				ch = c
			}
		}
		if ch == nil {
			return nil, fmt.Errorf("CA offered no tls-alpn-01 challenge")
		}
		cert, err := r.ca.TLSALPN01ChallengeCert(ch.Token, name)
		if err != nil {
			return nil, err
		}
		r.setChallenge(name, &cert)
		defer r.setChallenge(name, nil)
		if _, err := r.ca.Accept(ctx, ch); err != nil {
			return nil, err
		}
		if _, err := r.ca.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, err
		}
	}
	if o, err = r.ca.WaitOrder(ctx, o.URI); err != nil {
		return nil, err
	}
	chain, _, err := r.ca.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	return chain, err
}

func (r *Relay) setChallenge(name string, c *tls.Certificate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c == nil {
		delete(r.challenges, name)
	} else {
		r.challenges[name] = c
	}
}

// serveChallenge completes an acme-tls/1 handshake for name if an order is pending, else just closes.
func (r *Relay) serveChallenge(name string, c net.Conn) {
	defer c.Close()
	r.mu.Lock()
	cert := r.challenges[name]
	r.mu.Unlock()
	if cert == nil {
		return
	}
	tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{acme.ALPNProto}}).Handshake()
}

// revokeUnpaired revokes, through the account that ordered them, the certificates of devices that were
// unpaired (SPEC §4), however that happened: Unpair, the CLI or a direct store change. Best effort: a CA
// that cannot be reached is retried on the next pass; a definite answer from the CA, or an expired cert, ends it.
func (r *Relay) revokeUnpaired() {
	if r.ca == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	certs, err := r.store.UnpairedCerts(ctx)
	if err != nil {
		log.Printf("revocation: store: %v", err)
		return
	}
	for id, der := range certs {
		c, perr := x509.ParseCertificate(der)
		var acmeErr *acme.Error
		switch err := r.ca.RevokeCert(ctx, nil, der, acme.CRLReasonCessationOfOperation); {
		case err == nil:
			log.Printf("device %s: certificate revoked after unpairing", id)
		case perr == nil && time.Now().After(c.NotAfter):
			log.Printf("device %s: certificate expired, nothing to revoke", id)
		case errors.As(err, &acmeErr):
			log.Printf("device %s: CA refused revocation: %v", id, err)
		default:
			log.Printf("device %s: revocation failed, retrying: %v", id, err)
			continue
		}
		if err := r.store.DropCert(ctx, id); err != nil {
			log.Printf("device %s: revocation: store: %v", id, err)
		}
	}
}
