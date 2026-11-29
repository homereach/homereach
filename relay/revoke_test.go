package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"golang.org/x/crypto/acme"
)

// fakeCA answers just enough ACME (RFC 8555) for RevokeCert and records what was revoked.
type fakeCA struct {
	mu      sync.Mutex
	revoked map[string]int // cert DER (as string) → reason
}

func newFakeCA(t *testing.T) (*fakeCA, *acme.Client) {
	ca := &fakeCA{revoked: map[string]int{}}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Replay-Nonce", "n")
		switch req.URL.Path {
		case "/dir":
			json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct",
				"newOrder": srv.URL + "/order", "revokeCert": srv.URL + "/revoke"})
		case "/nonce":
		case "/revoke":
			var jws struct{ Payload string }
			json.NewDecoder(req.Body).Decode(&jws)
			p, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var body struct {
				Certificate string
				Reason      int
			}
			json.Unmarshal(p, &body)
			der, _ := base64.RawURLEncoding.DecodeString(body.Certificate)
			ca.mu.Lock()
			ca.revoked[string(der)] = body.Reason
			ca.mu.Unlock()
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return ca, &acme.Client{Key: key, KID: acme.KeyID(srv.URL + "/acct/1"), DirectoryURL: srv.URL + "/dir"}
}

func (ca *fakeCA) reason(der []byte) (int, bool) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	r, ok := ca.revoked[string(der)]
	return r, ok
}

// SPEC §4: once a device is unpaired, by any route, the relay revokes its last certificate with reason
// cessationOfOperation through the account that ordered it. Paired devices keep theirs.
func TestRevokeOnUnpair(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	ca, client := newFakeCA(t)
	r := New("test.local", store, tls.Certificate{})
	r.IssueDeviceCerts(NewACMEIssuer(client))

	gone, kept := "aaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	_, goneCert := selfSigned(t, gone+".test.local")
	_, keptCert := selfSigned(t, kept+".test.local")
	for id, der := range map[string][]byte{gone: goneCert.Raw, kept: keptCert.Raw} {
		store.AddDevice(ctx, id)
		if err := store.SaveCert(ctx, id, der); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RemoveDevice(ctx, gone); err != nil { // as the CLI does, with no relay involved
		t.Fatal(err)
	}

	// The CA is unreachable at first: the cert stays queued for the next pass.
	r.ca = NewACMEIssuer(&acme.Client{Key: client.Key, KID: client.KID, DirectoryURL: "http://127.0.0.1:1/dir"})
	r.revokeUnpaired()
	if left, _ := store.UnpairedCerts(ctx); len(left) != 1 {
		t.Fatalf("pending after a failed revocation: %d certs, want 1", len(left))
	}

	r.ca = NewACMEIssuer(client)
	r.revokeUnpaired()
	if reason, ok := ca.reason(goneCert.Raw); !ok || reason != int(acme.CRLReasonCessationOfOperation) {
		t.Fatalf("unpaired device's cert: revoked %v, reason %d", ok, reason)
	}
	if _, ok := ca.reason(keptCert.Raw); ok {
		t.Fatal("paired device's cert was revoked")
	}
	if left, _ := store.UnpairedCerts(ctx); len(left) != 0 {
		t.Fatalf("%d certs still pending after revocation", len(left))
	}
}

type refusingIssuer struct{ calls int }

func (*refusingIssuer) Issue(context.Context, string, []byte) ([][]byte, error) { return nil, nil }
func (i *refusingIssuer) Revoke(context.Context, []byte) error {
	i.calls++
	return fmt.Errorf("%w: unauthorized", ErrRefused)
}

// Any Issuer works; a refusal is final, so the cert is not retried on every pass.
func TestRevokeRefusedIsFinal(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, tls.Certificate{})
	ca := &refusingIssuer{}
	r.IssueDeviceCerts(ca)
	id := "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	_, cert := selfSigned(t, id+".test.local")
	store.SaveCert(ctx, id, cert.Raw) // never paired, so already "unpaired"
	r.revokeUnpaired()
	r.revokeUnpaired()
	if left, _ := store.UnpairedCerts(ctx); len(left) != 0 || ca.calls != 1 {
		t.Fatalf("after refusal: %d pending, %d calls; want 0, 1", len(left), ca.calls)
	}
}
