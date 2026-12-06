package device

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/homereach/homereach/relay"
)

func pool(c tls.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Leaf)
	return p
}

// Pair, serve through the relay with auth, restart from saved state, serve again.
func TestDeviceThroughRelay(t *testing.T) {
	connect, err := loadOrCreate(filepath.Join(t.TempDir(), "connect.pem"), "connect.test.local")
	if err != nil {
		t.Fatal(err)
	}
	store := relay.NewFileStore(t.TempDir())
	r := relay.New("test.local", store, connect)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)
	addr := ln.Addr().String()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Got-XFF", req.Header.Get("X-Forwarded-For"))
		w.Header().Set("Got-Auth", req.Header.Get("Authorization"))
		io.Copy(w, req.Body)
	}))
	defer target.Close()

	tok, err := store.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	online := make(chan string, 1)
	cfg := Config{
		StateDir: t.TempDir(),
		Target:   strings.TrimPrefix(target.URL, "http://"),
		Auth:     "me:secret",
		PairURL:  "https://connect.test.local/pair/" + tok,
		Dial:     addr,
		RelayCAs: pool(connect),
		OnOnline: func(h string) { online <- h },
	}

	if err := Run(context.Background(), Config{StateDir: cfg.StateDir, Target: cfg.Target}); err == nil {
		t.Fatal("ran without auth and without NoAuth")
	}

	run := func(cfg Config) (string, func()) {
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() { errc <- Run(ctx, cfg) }()
		select {
		case h := <-online:
			return h, func() {
				cancel()
				if err := <-errc; err != nil {
					t.Errorf("Run: %v", err)
				}
			}
		case err := <-errc:
			t.Fatalf("Run returned early: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("device never came online")
		}
		return "", nil
	}

	check := func(host string) {
		serve, err := loadOrCreate(filepath.Join(cfg.StateDir, "serve.pem"), host)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool(serve)},
		}}
		var resp *http.Response
		for i := 0; ; i++ { // the relay registers the session just after the device sees its HELLO
			resp, err = client.Get("https://" + host + "/")
			if err == nil || i > 50 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("no credentials: status %d, want 401", resp.StatusCode)
		}

		req, _ := http.NewRequest("POST", "https://"+host+"/", strings.NewReader("ping"))
		req.SetBasicAuth("me", "secret")
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "ping" {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
		if !strings.HasPrefix(resp.Header.Get("Got-XFF"), "127.0.0.1") {
			t.Fatalf("X-Forwarded-For %q", resp.Header.Get("Got-XFF"))
		}
		if resp.Header.Get("Got-Auth") != "" {
			t.Fatal("credentials leaked to target")
		}

		// A page on another device posting here, with cached credentials: refused (SPEC §8).
		for _, h := range [][2]string{{"Sec-Fetch-Site", "same-site"}, {"Origin", "https://other.test.local"}} {
			req, _ = http.NewRequest("POST", "https://"+host+"/", strings.NewReader("ping"))
			req.SetBasicAuth("me", "secret")
			req.Header.Set(h[0], h[1])
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("cross-origin POST with %s: %s: status %d, want 403", h[0], h[1], resp.StatusCode)
			}
		}
	}

	host, stop := run(cfg)
	if !strings.HasSuffix(host, ".test.local") {
		t.Fatalf("hostname %q", host)
	}
	check(host)
	stop()

	cfg.PairURL = "" // second run uses saved state only
	host2, stop := run(cfg)
	if host2 != host {
		t.Fatalf("hostname changed across restarts: %q then %q", host, host2)
	}
	check(host2)
	stop()
}

func TestTargetDownPage(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	target := ln.Addr().String()
	ln.Close() // nothing listens there now
	w := httptest.NewRecorder()
	proxy(target).ServeHTTP(w, httptest.NewRequest("GET", "https://x/", nil))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), target) {
		t.Fatalf("status %d, body %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-Robots-Tag"); got != noindex {
		t.Fatalf("X-Robots-Tag %q", got)
	}
}

func TestProxyNoindex(t *testing.T) {
	for _, own := range []string{"", "all"} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if own != "" {
				w.Header().Set("X-Robots-Tag", own)
			}
		}))
		w := httptest.NewRecorder()
		proxy(strings.TrimPrefix(up.URL, "http://")).ServeHTTP(w, httptest.NewRequest("GET", "https://x/", nil))
		up.Close()
		want := own
		if want == "" {
			want = noindex
		}
		if got := w.Header().Get("X-Robots-Tag"); got != want {
			t.Fatalf("upstream %q: X-Robots-Tag %q, want %q", own, got, want)
		}
	}
}
