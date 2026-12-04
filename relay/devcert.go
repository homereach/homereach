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

// Device certificates (SPEC §6): the device sends a CSR for its serve key, the relay checks it and asks
// its Issuer for the certificate. The serve key never leaves the device.

// reissueAfter caps issuance per device, counted from the NotBefore of the certificate kept in the Store,
// so it survives restarts. Let's Encrypt allows 5 certificates per exact name per 7 days (SPEC §6); it
// backdates NotBefore by an hour, which leaves the cap at 47 h at worst, still under that limit.
const reissueAfter = 48 * time.Hour

type certError struct{ code, msg string }

func (e *certError) Error() string { return e.code + ": " + e.msg }

// IssueDeviceCerts lets devices obtain public certificates through ca, e.g. an ACMEIssuer from
// LetsEncryptAccount. Call before Serve.
func (r *Relay) IssueDeviceCerts(ca Issuer) { r.ca = ca }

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
	if r.issuing[id] {
		r.mu.Unlock()
		return "", &certError{"busy", "an order for this device is already in progress"}
	}
	r.issuing[id] = true // held while reading the cap too, so two requests cannot both pass it
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.issuing, id)
		r.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	last, err := r.store.Cert(ctx, id)
	if err != nil { // quota is at stake: refuse rather than order blind
		return "", &certError{"ca_error", "store unavailable, retry later"}
	}
	if c, err := x509.ParseCertificate(last); err == nil && time.Since(c.NotBefore) < reissueAfter {
		return "", &certError{"rate_limited", fmt.Sprintf("one certificate per device per %s", reissueAfter)}
	}
	chain, err := r.ca.Issue(ctx, name, der)
	if err == nil && len(chain) == 0 {
		err = errors.New("issuer returned no certificate")
	}
	if err != nil {
		return "", &certError{"ca_error", err.Error()}
	}
	// Kept for revocation on unpair (SPEC §4) and the issuance cap. Delivered either way: a store error must
	// not cost the device its cert.
	if err := r.store.SaveCert(ctx, id, chain[0]); err != nil {
		log.Printf("device %s: saving cert: %v", id, err)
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

// serveChallenge completes an acme-tls/1 handshake for name if the issuer has a pending order, else just closes.
func (r *Relay) serveChallenge(name string, c net.Conn) {
	defer c.Close()
	cr, _ := r.ca.(ChallengeResponder)
	if cr == nil {
		return
	}
	cert := cr.ChallengeCert(name)
	if cert == nil {
		return
	}
	tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{acme.ALPNProto}}).Handshake()
}

// revokeUnpaired revokes, through the issuer, the certificates of devices that were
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
		if perr == nil && time.Now().After(c.NotAfter) {
			log.Printf("device %s: certificate expired, nothing to revoke", id)
		} else if err := r.ca.Revoke(ctx, der); err == nil {
			log.Printf("device %s: certificate revoked after unpairing", id)
		} else if errors.Is(err, ErrRefused) {
			log.Printf("device %s: CA refused revocation: %v", id, err)
		} else {
			log.Printf("device %s: revocation failed, retrying: %v", id, err)
			continue
		}
		if err := r.store.DropCert(ctx, id); err != nil {
			log.Printf("device %s: revocation: store: %v", id, err)
		}
	}
}
