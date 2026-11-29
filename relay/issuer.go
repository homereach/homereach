package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/acme"
)

// Issuer obtains and revokes device certificates (SPEC §4, §6). The relay checks the CSR and applies the
// issuance cap before calling it. ACMEIssuer is the built-in one; others can use another CA or DNS-01.
type Issuer interface {
	// Issue returns the certificate chain (DER, leaf first) for csr, a validated request for exactly name.
	Issue(ctx context.Context, name string, csr []byte) ([][]byte, error)
	// Revoke revokes leaf with reason cessationOfOperation. An error wrapping ErrRefused is final (the CA
	// answered no); any other error is retried on the relay's next pass.
	Revoke(ctx context.Context, leaf []byte) error
}

// ErrRefused marks a final answer from the CA, which the relay does not retry.
var ErrRefused = errors.New("refused by the CA")

// ChallengeResponder is implemented by issuers that validate names through the relay itself: when the CA
// connects to <id>.D with ALPN acme-tls/1, the relay completes the handshake with ChallengeCert(name),
// if any, and the connection never reaches the device.
type ChallengeResponder interface {
	ChallengeCert(name string) *tls.Certificate
}

// ACMEIssuer orders device certificates from an ACME CA through a registered account, answering the
// TLS-ALPN-01 challenge on the relay's own listener: it already sees every connection to <id>.D.
type ACMEIssuer struct {
	Client *acme.Client

	mu         sync.Mutex
	challenges map[string]*tls.Certificate // while an order for that name is pending
}

func NewACMEIssuer(c *acme.Client) *ACMEIssuer {
	return &ACMEIssuer{Client: c, challenges: map[string]*tls.Certificate{}}
}

func (a *ACMEIssuer) Issue(ctx context.Context, name string, csr []byte) ([][]byte, error) {
	o, err := a.Client.AuthorizeOrder(ctx, acme.DomainIDs(name))
	if err != nil {
		return nil, err
	}
	for _, u := range o.AuthzURLs {
		z, err := a.Client.GetAuthorization(ctx, u)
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
		cert, err := a.Client.TLSALPN01ChallengeCert(ch.Token, name)
		if err != nil {
			return nil, err
		}
		a.setChallenge(name, &cert)
		defer a.setChallenge(name, nil)
		if _, err := a.Client.Accept(ctx, ch); err != nil {
			return nil, err
		}
		if _, err := a.Client.WaitAuthorization(ctx, z.URI); err != nil {
			return nil, err
		}
	}
	if o, err = a.Client.WaitOrder(ctx, o.URI); err != nil {
		return nil, err
	}
	chain, _, err := a.Client.CreateOrderCert(ctx, o.FinalizeURL, csr, true)
	return chain, err
}

func (a *ACMEIssuer) Revoke(ctx context.Context, leaf []byte) error {
	err := a.Client.RevokeCert(ctx, nil, leaf, acme.CRLReasonCessationOfOperation)
	if acmeErr := (*acme.Error)(nil); errors.As(err, &acmeErr) {
		return fmt.Errorf("%w: %v", ErrRefused, err)
	}
	return err
}

func (a *ACMEIssuer) ChallengeCert(name string) *tls.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.challenges[name]
}

func (a *ACMEIssuer) setChallenge(name string, c *tls.Certificate) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c == nil {
		delete(a.challenges, name)
	} else {
		a.challenges[name] = c
	}
}
