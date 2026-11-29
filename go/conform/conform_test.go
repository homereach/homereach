package conform

import (
	"context"
	"crypto/x509"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/homereach/homereach/go/device"
)

// TestGoDevice runs the whole suite against the Go device library: it checks the suite, and the device.
func TestGoDevice(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the full suite (~30 s)")
	}
	r, err := New(Options{Listen: "127.0.0.1:0", StateDir: t.TempDir(), Auth: "conform:secret", Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	target := httptest.NewServer(Routes())
	defer target.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(r.CAPEM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go device.Run(ctx, device.Config{
		StateDir: t.TempDir(),
		Target:   target.Listener.Addr().String(),
		Auth:     "conform:secret",
		PairURL:  r.PairURL(),
		Dial:     r.Addr().String(),
		RelayCAs: roots,
	})

	for _, res := range r.Run(30*time.Second, nil) {
		t.Logf("%s %-8s %-18s %s %s (%s)", res.Status, res.Profile, res.Case, res.Spec, res.Detail, res.Took.Round(time.Millisecond))
		if res.Status == Fail {
			t.Errorf("%s/%s: %s", res.Profile, res.Case, res.Detail)
		}
	}
}
