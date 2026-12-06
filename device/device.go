// Package device is the device side of Homereach for desktops and hubs: it pairs with a relay,
// keeps one session open, and serves a local HTTP target to browsers behind basic auth.
package device

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"log"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/homereach/homereach/mux"
)

type Config struct {
	StateDir string // holds identity.pem, serve.pem and relay
	Target   string // host:port of the local HTTP server to expose
	Auth     string // "user:pass" for basic auth; required unless NoAuth
	NoAuth   bool
	PairURL  string // https://connect.D/pair/<token>, needed on first run only

	Dial     string         // dial address override, default <relay host>:443
	RelayCAs *x509.CertPool // nil = system roots
	OnOnline func(hostname string)
	// OnPublic is called once per session when the device serves a public certificate, so browsers open
	// https://<hostname> without a warning: at once if it already has one, else when the relay sends it.
	OnPublic func(hostname string)

	// Browser addresses: Block is refused, and when Allow is set only it is admitted.
	Allow, Block []netip.Prefix
}

// Run keeps the device online until ctx ends. It reconnects with backoff and stops only
// on ctx cancellation or when the relay refuses the device.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Target == "" {
		return errors.New("no target")
	}
	user, pass, _ := strings.Cut(cfg.Auth, ":")
	if !cfg.NoAuth && (user == "" || pass == "") {
		return errors.New(`basic auth required: set "user:pass" or explicitly disable auth`)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	host, token, err := relayHost(cfg)
	if err != nil {
		return err
	}
	ident, err := loadOrCreate(filepath.Join(cfg.StateDir, "identity.pem"), "")
	if err != nil {
		return err
	}
	handler := proxy(cfg.Target)
	if !cfg.NoAuth {
		handler = basicAuth(user, pass, handler)
	}
	// Until D is on the PSL every device is the same site to browsers, so neither SameSite cookies nor
	// cached basic auth stop a page on another device from posting here (SPEC §8).
	handler = http.NewCrossOriginProtection().Handler(handler)

	backoff := time.Second
	for {
		connected, err := connectOnce(ctx, cfg, host, ident, handler, &token)
		if ctx.Err() != nil {
			return nil
		}
		var ga mux.GoAwayError
		if errors.As(err, &ga) && ga.Code == mux.GoUnauthorized {
			return errors.New("relay refused this device (not paired, or pairing token used/expired): pair again")
		}
		if connected {
			backoff = time.Second
		}
		wait := time.Duration(float64(backoff) * (0.8 + 0.4*mrand.Float64()))
		log.Printf("relay disconnected (%v), retrying in %s", err, wait.Round(time.Second))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

func connectOnce(ctx context.Context, cfg Config, host string, ident tls.Certificate, handler http.Handler, token *string) (bool, error) {
	addr := cfg.Dial
	if addr == "" {
		addr = net.JoinHostPort(host, "443")
	}
	d := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: cfg.RelayCAs, Certificates: []tls.Certificate{ident}, NextProtos: []string{mux.ALPN}, MinVersion: tls.VersionTLS12}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, err
	}
	local := mux.Hello{Window: 256 << 10, MaxStreams: 32, MaxFrame: 16 << 10, TLS: "device", Pair: *token, SW: "homereach"}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := mux.WriteHello(c, local); err != nil {
		c.Close()
		return false, err
	}
	peer, err := mux.ReadHello(c)
	if err != nil {
		c.Close()
		return false, err
	}
	c.SetDeadline(time.Time{})
	*token = "" // the relay knows us now

	// Self-signed until the relay gets us a public certificate (keepCert).
	servePath := filepath.Join(cfg.StateDir, "serve.pem")
	serve, err := loadOrCreate(servePath, peer.Hostname)
	if err != nil {
		c.Close()
		return false, err
	}
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(&serve)
	replies := make(chan ctrlReply, 1)
	s := mux.NewSession(c.(*tls.Conn), local, peer, true, func(_ *mux.Session, p []byte) {
		var m ctrlReply
		if json.Unmarshal(p, &m) == nil {
			select {
			case replies <- m:
			default: // nobody waiting: stale reply
			}
		}
	})
	go keepCert(s, servePath, peer.Hostname, &cur, replies, cfg.OnPublic)
	go func() {
		select {
		case <-ctx.Done():
			s.Close()
		case <-s.Done():
		}
	}()
	if cfg.OnOnline != nil {
		cfg.OnOnline(peer.Hostname)
	}
	// Close idle keep-alives quickly: each one holds a device stream slot (SPEC §8).
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second}
	srv.Serve(tls.NewListener(filtered{s, cfg.Allow, cfg.Block}, &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cur.Load(), nil },
		NextProtos:     []string{"http/1.1"},
	}))
	<-s.Done()
	return true, s.Err()
}

// relayHost returns the relay control host and a pairing token (empty once paired).
func relayHost(cfg Config) (string, string, error) {
	path := filepath.Join(cfg.StateDir, "relay")
	if cfg.PairURL == "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", "", errors.New("not paired yet: provide a pairing URL")
		}
		return strings.TrimSpace(string(b)), "", nil
	}
	u, err := url.Parse(cfg.PairURL)
	tok, ok := "", false
	if err == nil {
		tok, ok = strings.CutPrefix(u.Path, "/pair/")
	}
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || !ok || tok == "" {
		return "", "", fmt.Errorf("bad pairing URL %q, want https://connect.<domain>/pair/<token>", cfg.PairURL)
	}
	return u.Hostname(), tok, os.WriteFile(path, []byte(u.Hostname()+"\n"), 0o600)
}

func proxy(target string) http.Handler {
	u := &url.URL{Scheme: "http", Host: target}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.SetXForwarded() // X-Forwarded-For carries the browser address the relay reported
		},
		// Device hostnames are public in Certificate Transparency logs: keep them out of search engines
		// unless the local server says otherwise.
		ModifyResponse: func(res *http.Response) error {
			if res.Header.Get("X-Robots-Tag") == "" {
				res.Header.Set("X-Robots-Tag", noindex)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("local server %s: %v", target, err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Retry-After", "5")
			w.Header().Set("X-Robots-Tag", noindex)
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, targetDown, html.EscapeString(target))
		},
	}
}

const noindex = "noindex, nofollow"

// targetDown is shown when the tunnel works but the local server does not answer.
const targetDown = `<!doctype html><meta name="viewport" content="width=device-width"><title>Nobody home</title>
<style>
:root{--bg:#fbfaf7;--text:#1f1b2a;--accent:#5b3fa8;--code-bg:#f3f1f5}
@media (prefers-color-scheme:dark){:root{--bg:#14121a;--text:#ece9f2;--accent:#b8a2f2;--code-bg:#221f2c}}
body{font:16px/1.5 system-ui,sans-serif;max-width:32em;margin:12vh auto;padding:0 1em;background:var(--bg);color:var(--text);text-align:center}
a{color:var(--accent)}
.u{display:inline-block;animation:trot 1.6s ease-in-out infinite}
@keyframes trot{50%%{transform:translateY(-.15em) rotate(-6deg)}}
@media (prefers-reduced-motion:reduce){.u{animation:none}}
code{background:var(--code-bg);padding:0 .2em}
</style>
<svg class="u" width="96" height="96" viewBox="0 0 64 64" aria-hidden="true"><defs><clipPath id="hn"><path d="M29 15L44 1L35 18Z"/></clipPath></defs><path d="M14 62C12 44 14 26 24 15L25 6L31 13C36 14 40 17 44 22L55 35C58 39 56 44 51 44C46 44 42 42 38 41C35 46 36 54 40 62Z" fill="#ffffff" stroke="#4a3a63" stroke-width="2" stroke-linejoin="round"/><path d="M22 12C8 20 2 42 4 62H12C11 44 13 30 25 17Z" fill="#f48fb8"/><path d="M23 16C13 24 10 42 12 62H17C15 44 17 30 26 19Z" fill="#9a6fd6"/><path d="M24 9C18 10 14 13 12 17C17 15 21 15 25 16Z" fill="#7cc4f0"/><path d="M29 15L44 1L35 18Z" fill="#f5b72e"/><g clip-path="url(#hn)"><path d="M30 13L39 16.5M33 9.5L42 13M36 6L45 9.5" stroke="#e0952a" stroke-width="1.6" stroke-linecap="round"/></g><circle cx="36" cy="25" r="2.4" fill="#4a3a63"/><circle cx="51" cy="39" r="1.4" fill="#f48fb8"/><path d="M26 9L27 14L29.5 13Z" fill="#f48fb8"/></svg>
<h1>The tunnel works. Nobody's home.</h1>
<p>Our unicorn galloped all the way here, but nothing answers at <code>%s</code> on the machine running <code>homereach</code>.</p>
<p>Start the server there, then <a href="">reload</a>. The unicorn will wait.</p>`

func basicAuth(user, pass string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(u), []byte(user)) != 1 || subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="homereach"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Header.Del("Authorization") // don't leak our credentials to the target
		next.ServeHTTP(w, r)
	})
}

// loadOrCreate returns the key+cert stored in path, or makes a self-signed P-256 one.
// With dns set, a stored cert for another name is replaced.
func loadOrCreate(path, dns string) (tls.Certificate, error) {
	if b, err := os.ReadFile(path); err == nil {
		c, err := tls.X509KeyPair(b, b)
		if err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
		if dns == "" || slices.Contains(c.Leaf.DNSNames, dns) {
			return c, nil
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "homereach device"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if dns != "" {
		tmpl.Subject.CommonName = dns
		tmpl.DNSNames = []string{dns}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	b := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(b, b)
}
