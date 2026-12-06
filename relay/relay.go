// Package relay is the Homereach relay (SPEC.md): SNI passthrough to devices, mTLS control sessions on connect.<domain>.
package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/text/language"

	"github.com/homereach/homereach/mux"
)

var (
	b32  = base32.StdEncoding.WithPadding(base32.NoPadding)
	idRe = regexp.MustCompile(`^[a-z2-7]{26}$`) // shape of DeviceID (SPEC §1, §7)
)

type Relay struct {
	domain  string
	store   Store
	tlsCfg  *tls.Config // devices: mTLS, ALPN homereach/1
	webCfg  *tls.Config // browsers that open a pairing link
	acmeCfg *tls.Config // the CA validating connect.D, set by UseACME

	ca      Issuer            // set by IssueDeviceCerts
	acmeMgr *autocert.Manager // set by UseLetsEncrypt

	recheck   time.Duration // how often live sessions are checked against the store (unpairing)
	limits    Limits
	open      atomic.Int64
	ipRate    *window
	devRate   *window
	ipBrowser *gauge
	startOnce sync.Once

	// HandleOther, if set, receives connections for hostnames that are neither connect.D nor a device,
	// e.g. a dashboard served on the same :443. c replays the ClientHello and still has the relay's
	// 10 s handshake deadline; the handler owns c. Unset, such connections are closed. Set before Serve.
	HandleOther func(sni string, c net.Conn)

	// Events, if set, receives online/offline, stream and certificate events. Set before Serve.
	Events Events

	// Admit, if set, is asked before each browser connection to a device; false closes the connection
	// (e.g. a hosted relay's traffic quota). Called on the relay's goroutines: must return quickly. Set before Serve.
	Admit func(deviceID string) bool

	// Abuse is the operator's abuse contact email shown on the connect.D page; set before Serve.
	Abuse string

	mu       sync.Mutex
	sessions map[string]*mux.Session
	usage    map[string]*usage
	slots    map[string]*slots // per device, sized by its HELLO max_streams
	issuing  map[string]bool   // device IDs with an order in flight
}

// New makes a relay for domain that keeps devices and tokens in store; cert serves connect.<domain>.
func New(domain string, store Store, cert tls.Certificate) *Relay {
	r := &Relay{
		domain:   strings.ToLower(domain),
		store:    store,
		sessions: map[string]*mux.Session{},
		usage:    map[string]*usage{},
		slots:    map[string]*slots{},
		issuing:  map[string]bool{},
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientAuth:   tls.RequireAnyClientCert, // identity = SPKI hash, no CA (SPEC §3)
			NextProtos:   []string{mux.ALPN},
			MinVersion:   tls.VersionTLS12,
		},
		webCfg: &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12},
	}
	r.tlsCfg.GetConfigForClient = r.configFor
	r.recheck = time.Minute
	r.SetLimits(DefaultLimits)
	return r
}

// configFor picks the connect.D config from the ClientHello, so browsers are never asked for a client cert.
func (r *Relay) configFor(h *tls.ClientHelloInfo) (*tls.Config, error) {
	switch {
	case slices.Contains(h.SupportedProtos, mux.ALPN):
		return nil, nil
	case r.acmeCfg != nil && slices.Contains(h.SupportedProtos, acme.ALPNProto):
		return r.acmeCfg, nil
	default:
		return r.webCfg, nil
	}
}

// UseACME serves connect.<domain> with a certificate from m instead of the static one.
// Validation is TLS-ALPN-01 on the same listener, so no port 80. Call before Serve.
func (r *Relay) UseACME(m *autocert.Manager) {
	for _, c := range []*tls.Config{r.tlsCfg, r.webCfg} {
		c.Certificates = nil
		c.GetCertificate = m.GetCertificate
	}
	// The CA's validator has no client cert, so it gets a config without mTLS; handleDevice then drops it on ALPN.
	r.acmeCfg = &tls.Config{GetCertificate: m.GetCertificate, NextProtos: []string{acme.ALPNProto}}
}

// SetLimits replaces DefaultLimits. Call before Serve.
func (r *Relay) SetLimits(l Limits) {
	r.limits = l
	r.ipRate = newWindow(l.RateWindow, l.IPConnRate)
	r.devRate = newWindow(l.RateWindow, l.DeviceConnRate)
	r.ipBrowser = &gauge{max: l.IPBrowserConns, n: map[string]int{}}
}

func (r *Relay) Serve(ln net.Listener) error {
	r.startOnce.Do(func() {
		go r.revokeLoop()
		go r.usageLoop()
		if r.acmeMgr != nil {
			go r.prewarmCert()
		}
	})
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		if r.open.Load() >= r.limits.MaxConns || !r.ipRate.allow(ipOf(c.RemoteAddr())) {
			c.Close() // before any TLS work, so floods stay cheap
			continue
		}
		r.open.Add(1)
		go func() {
			defer r.open.Add(-1)
			r.handle(c)
		}()
	}
}

func (r *Relay) usageLoop() {
	for range time.Tick(time.Hour) {
		r.mu.Lock()
		all := maps.Clone(r.usage)
		r.mu.Unlock()
		for id, u := range all {
			u.log(id, "last hour")
		}
	}
}

// revokeLoop ends live sessions of devices that were unpaired (removed from the store) since they connected,
// and revokes their certificates.
func (r *Relay) revokeLoop() {
	for range time.Tick(r.recheck) {
		r.revokeUnpaired()
		r.mu.Lock()
		live := maps.Clone(r.sessions)
		r.mu.Unlock()
		for id, s := range live {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			known, err := r.store.Known(ctx, id)
			cancel()
			if err == nil && !known { // on a store error, keep the session: an outage is not a revocation
				log.Printf("device %s unpaired, disconnecting", id)
				s.GoAway(mux.GoUnauthorized)
			}
		}
	}
}

func (r *Relay) online(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id] != nil
}

func (r *Relay) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	sni, protos, pc, err := peekHello(c)
	if err != nil {
		c.Close()
		return
	}
	if sni == "connect."+r.domain {
		r.handleDevice(pc)
		return
	}
	if id, ok := strings.CutSuffix(sni, "."+r.domain); ok && idRe.MatchString(id) {
		if slices.Contains(protos, acme.ALPNProto) {
			r.serveChallenge(sni, pc) // the CA validating a device cert order; never reaches the device
			return
		}
		c.SetDeadline(time.Time{})
		r.handleBrowser(id, pc)
		return
	}
	if r.HandleOther != nil {
		r.HandleOther(sni, pc)
		return
	}
	c.Close()
}

func (r *Relay) handleBrowser(id string, c net.Conn) {
	r.mu.Lock()
	s, u, slots := r.sessions[id], r.usage[id], r.slots[id]
	r.mu.Unlock()
	ip := ipOf(c.RemoteAddr())
	if s == nil || (r.Admit != nil && !r.Admit(id)) || !r.devRate.allow(id) || !r.ipBrowser.acquire(ip) {
		c.Close()
		return
	}
	defer r.ipBrowser.release(ip)
	queuedAt := time.Now()
	// The device never sees more concurrent streams than it declared: extra browsers wait here, where a
	// queued connection costs almost nothing, instead of being refused like on the LAN.
	wait := time.NewTimer(r.limits.QueueWait)
	defer wait.Stop()
	if !slots.acquire(ip, wait.C, s.Done()) {
		c.Close()
		return
	}
	defer slots.release(ip)
	meta, _ := json.Marshal(map[string]string{"remote": c.RemoteAddr().String()})
	st, err := s.Open(meta)
	if err != nil {
		c.Close()
		return
	}
	opened := time.Now()
	var in, out atomic.Int64
	pipe(c, st, r.limits.Idle, &in, &out, u.inRate, u.outRate)
	u.streams.Add(1)
	u.in.Add(in.Load())
	u.out.Add(out.Load())
	if r.Events != nil {
		r.Events.StreamEnded(id, StreamStats{In: in.Load(), Out: out.Load(), Queued: opened.Sub(queuedAt), Duration: time.Since(opened)})
	}
}

func (r *Relay) handleDevice(c net.Conn) {
	tc := tls.Server(c, r.tlsCfg)
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		return
	}
	cs := tc.ConnectionState()
	switch {
	case cs.NegotiatedProtocol == "http/1.1" || cs.NegotiatedProtocol == "":
		r.serveRelayPage(tc)
		return
	case cs.NegotiatedProtocol != mux.ALPN || len(cs.PeerCertificates) == 0:
		return
	}
	id := DeviceID(cs.PeerCertificates[0])
	h, err := mux.ReadHello(tc)
	if err != nil {
		if errors.Is(err, mux.ErrProtocol) { // e.g. max_frame below 8192 (SPEC §5.2): tell the device why
			mux.WriteGoAway(tc, mux.GoProtocol)
		}
		return
	}
	// Only passthrough is implemented; "relay" TLS mode is refused (SPEC §7).
	authorized := h.TLS == "" || h.TLS == "device"
	if authorized {
		var err error
		if authorized, err = r.pairOrKnown(id, h.Pair); err != nil {
			// A store outage must not look like "unauthorized": devices give up on that and need re-pairing.
			log.Printf("device %s: store: %v", id, err)
			mux.WriteGoAway(tc, mux.GoInternal)
			return
		}
	}
	if !authorized {
		mux.WriteGoAway(tc, mux.GoUnauthorized)
		return
	}
	local := mux.Hello{Window: 256 << 10, MaxStreams: 1024, MaxFrame: 16 << 10, Hostname: id + "." + r.domain}
	if err := mux.WriteHello(tc, local); err != nil {
		return
	}
	tc.SetDeadline(time.Time{})
	s := mux.NewSession(tc, local, h, false, func(s *mux.Session, p []byte) { r.onCtrl(id, s, p) })

	r.mu.Lock()
	old := r.sessions[id]
	r.sessions[id] = s
	r.slots[id] = newSlots(int(min(h.MaxStreams, 1024)))
	if r.usage[id] == nil { // kept across a replaced session, so counts are not lost
		r.usage[id] = newUsage(r.limits.DeviceBandwidth)
	}
	r.mu.Unlock()
	if old != nil {
		old.GoAway(mux.GoReplaced)
	}
	log.Printf("device %s online", id)
	if r.Events != nil {
		r.Events.Online(DeviceInfo{ID: id, Remote: tc.RemoteAddr().String(), Software: h.SW, MaxStreams: h.MaxStreams, Since: time.Now()})
	}
	<-s.Done()
	r.mu.Lock()
	var u *usage
	if r.sessions[id] == s {
		delete(r.sessions, id)
		delete(r.slots, id)
		u = r.usage[id]
		delete(r.usage, id)
	}
	r.mu.Unlock()
	log.Printf("device %s offline: %v", id, s.Err())
	if u != nil {
		u.log(id, "session")
		if r.Events != nil {
			r.Events.Offline(id, s.Err())
		}
	}
}

// logoURI is homereach.dev/brand/logo-mark.svg as a data URI.
const logoURI = `data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'><defs><clipPath id='hn'><path d='M29 15L44 1L35 18Z'/></clipPath><clipPath id='hr'><path d='M32 4Q34 4 36 5.5L58 23Q61 26 61 30V54Q61 61 54 61H10Q3 61 3 54V30Q3 26 6 23L28 5.5Q30 4 32 4Z'/></clipPath></defs><path d='M32 4Q34 4 36 5.5L58 23Q61 26 61 30V54Q61 61 54 61H10Q3 61 3 54V30Q3 26 6 23L28 5.5Q30 4 32 4Z' fill='%234a3a63'/><g clip-path='url(%23hr)'><g transform='translate(11 16) scale(.74)'><path d='M14 62C12 44 14 26 24 15L25 6L31 13C36 14 40 17 44 22L55 35C58 39 56 44 51 44C46 44 42 42 38 41C35 46 36 54 40 62Z' fill='%23ffffff'/><path d='M22 12C8 20 2 42 4 62H12C11 44 13 30 25 17Z' fill='%23f48fb8'/><path d='M23 16C13 24 10 42 12 62H17C15 44 17 30 26 19Z' fill='%239a6fd6'/><path d='M24 9C18 10 14 13 12 17C17 15 21 15 25 16Z' fill='%237cc4f0'/><path d='M29 15L44 1L35 18Z' fill='%23f5b72e'/><g clip-path='url(%23hn)'><path d='M30 13L39 16.5M33 9.5L42 13M36 6L45 9.5' stroke='%23e0952a' stroke-width='1.6' stroke-linecap='round'/></g><circle cx='36' cy='25' r='2.4' fill='%234a3a63'/><circle cx='51' cy='39' r='1.4' fill='%23f48fb8'/><path d='M26 9L27 14L29.5 13Z' fill='%23f48fb8'/></g></g></svg>`

// relayPage borrows the homereach.dev look: same tokens, logo and type.
const relayPage = `<!doctype html>
<html lang="{{lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{title}}</title>
<link rel="icon" href="` + logoURI + `">
<style>
  :root { --bg: #fbfaf7; --surface: #ffffff; --text: #1f1b2a; --muted: #5f5a6b; --line: #e6e2ea; --accent: #5b3fa8; --accent-soft: #efeaf8; }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #14121a; --surface: #1c1925; --text: #ece9f2; --muted: #a39dae; --line: #2e2a38; --accent: #b8a2f2; --accent-soft: #2a2342; }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 17px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  a { color: var(--accent); }
  .wrap { max-width: 640px; margin: 0 auto; padding: 0 20px; }
  nav { padding: 20px 0; }
  .logo { font-weight: 700; font-size: 19px; color: var(--text); text-decoration: none; display: inline-flex; gap: 8px; align-items: center; }
  main { padding: 56px 0; }
  .status { display: inline-block; font-size: 13px; color: var(--accent); background: var(--accent-soft); padding: 4px 10px; border-radius: 99px; margin-bottom: 20px; }
  h1 { font-size: clamp(32px, 6vw, 44px); line-height: 1.1; letter-spacing: -0.02em; margin: 0 0 16px; }
  .lead { font-size: 19px; color: var(--muted); margin: 0 0 32px; }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: 14px; padding: 22px; }
  .card h2 { margin: 0 0 6px; font-size: 18px; }
  .card p { margin: 0; color: var(--muted); font-size: 15px; }
  footer { border-top: 1px solid var(--line); padding: 28px 0 40px; color: var(--muted); font-size: 14px; }
</style>
</head>
<body>
<div class="wrap">
  <nav>
    <a class="logo" href="https://homereach.dev">
      <img src="` + logoURI + `" width="24" height="24" alt="">
      Homereach
    </a>
  </nav>
  <main>
    <span class="status">{{status}}</span>
    <h1>{{h1}}</h1>
    <p class="lead">{{lead}}</p>
    <div class="card">
      <h2>{{cardh}}</h2>
      <p>{{cardp}}</p>
    </div>
  </main>
</div>
<footer><div class="wrap">{{footer}} · <a href="https://homereach.dev">homereach.dev</a>{{abuse}}</div></footer>
</body>
</html>
`

// relayText is the connect.D page copy per language. Values are trusted HTML.
var relayText = []map[string]string{
	{
		"lang":   "en",
		"title":  "Homereach relay",
		"status": "Relay",
		"h1":     "This address is for devices.",
		"lead":   "Your browser reached a Homereach relay. Devices connect here; there is nothing to see in a browser.",
		"cardh":  "Got a pairing link?",
		"cardp":  "Paste it into your device's <b>Reach via Homereach</b> field. It works once and expires after 15 minutes. Opening it here did not use it up.",
		"footer": "An open protocol for reaching your own devices",
		"abuse":  "Report abuse:",
	},
	{
		"lang":   "fr",
		"title":  "Relais Homereach",
		"status": "Relais",
		"h1":     "Cette adresse est réservée aux appareils.",
		"lead":   "Votre navigateur a atteint un relais Homereach. Les appareils s'y connectent ; il n'y a rien à voir dans un navigateur.",
		"cardh":  "Vous avez un lien d'appairage ?",
		"cardp":  "Collez-le dans le champ <b>Accès via Homereach</b> de votre appareil. Il ne fonctionne qu'une fois et expire au bout de 15 minutes. L'avoir ouvert ici ne l'a pas consommé.",
		"footer": "Un protocole ouvert pour accéder à vos propres appareils",
		"abuse":  "Signaler un abus :",
	},
}

var relayLangs = language.NewMatcher([]language.Tag{language.English, language.French}) // same order as relayText

// serveRelayPage answers one browser request on connect.D with a static explanation in the browser's
// language. It never touches pairing state.
func (r *Relay) serveRelayPage(c net.Conn) {
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	prefs, _, _ := language.ParseAcceptLanguage(req.Header.Get("Accept-Language"))
	_, i, _ := relayLangs.Match(prefs...)
	t := relayText[i]
	abuse := ""
	if r.Abuse != "" {
		a := html.EscapeString(r.Abuse)
		abuse = " · " + t["abuse"] + ` <a href="mailto:` + a + `">` + a + `</a>`
	}
	page := strings.NewReplacer("{{lang}}", t["lang"], "{{title}}", t["title"], "{{status}}", t["status"], "{{h1}}", t["h1"],
		"{{lead}}", t["lead"], "{{cardh}}", t["cardh"], "{{cardp}}", t["cardp"], "{{footer}}", t["footer"], "{{abuse}}", abuse).Replace(relayPage)
	body := page
	if req.Method == http.MethodHead {
		body = ""
	}
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Language: %s\r\nVary: Accept-Language\r\n"+
		"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:\r\nReferrer-Policy: no-referrer\r\nX-Robots-Tag: noindex\r\n"+
		"Content-Length: %d\r\nConnection: close\r\n\r\n%s", t["lang"], len(page), body)
}

// pairOrKnown reports whether device id may connect, pairing it with token if it is new.
func (r *Relay) pairOrKnown(id, token string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	known, err := r.store.Known(ctx, id)
	if known || err != nil || token == "" {
		return known, err
	}
	return r.store.Pair(ctx, id, token)
}

func (r *Relay) onCtrl(id string, s *mux.Session, p []byte) {
	var m struct {
		Op  string          `json:"op"`
		ID  json.RawMessage `json:"id"`
		CSR string          `json:"csr"`
	}
	if json.Unmarshal(p, &m) != nil {
		return
	}
	if m.Op != "cert" {
		b, _ := json.Marshal(map[string]any{"op": "error", "id": m.ID, "code": "unknown_op"})
		s.WriteCtrl(b)
		return
	}
	chain, err := r.deviceCert(id, m.CSR)
	reply := map[string]any{"op": "cert", "id": m.ID, "chain": chain}
	var ce *certError
	if errors.As(err, &ce) {
		reply = map[string]any{"op": "error", "id": m.ID, "code": ce.code, "msg": ce.msg}
		log.Printf("device %s: cert: %s: %s", id, ce.code, ce.msg)
	}
	b, _ := json.Marshal(reply)
	werr := s.WriteCtrl(b)
	if errors.Is(werr, mux.ErrFrameTooLarge) {
		log.Printf("device %s: cert: chain of %d bytes does not fit max_frame", id, len(b))
		b, _ = json.Marshal(map[string]any{"op": "error", "id": m.ID, "code": "ca_error", "msg": "certificate chain larger than max_frame"})
		s.WriteCtrl(b)
		return
	}
	if werr == nil && err == nil {
		log.Printf("device %s: cert issued", id)
		if r.Events != nil {
			r.Events.CertIssued(id)
		}
	}
}

// pipe copies both ways between a browser connection and a stream, half-closing as each side finishes.
// It closes both when no bytes move in either direction for idle (stalled or slowloris clients),
// and counts bytes: in = browser to device, out = device to browser, each paced by its bucket if not nil.
func pipe(c net.Conn, st *mux.Stream, idle time.Duration, in, out *atomic.Int64, inRate, outRate *bucket) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(idle / 4)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) > idle {
					c.Close()
					st.Close()
					return
				}
			}
		}
	}()

	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(counter{st, in, &last, inRate}, c)
		if err == nil {
			err = st.CloseWrite()
		}
		errc <- err
	}()
	go func() {
		_, err := io.Copy(counter{c, out, &last, outRate}, st)
		if cw, ok := c.(interface{ CloseWrite() error }); ok && err == nil {
			err = cw.CloseWrite()
		}
		errc <- err
	}()
	if err := <-errc; err != nil {
		c.Close()
		st.Close()
	}
	<-errc
	c.Close()
	st.Close()
}

// DeviceID is the hostname label for a device identity certificate (SPEC §1).
func DeviceID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return strings.ToLower(b32.EncodeToString(sum[:]))[:26]
}

// peekHello reads the TLS ClientHello without answering it (SNI and ALPN offers), then hands back a conn that replays it.
func peekHello(c net.Conn) (string, []string, net.Conn, error) {
	var buf bytes.Buffer
	var sni string
	var protos []string
	errPeeked := errors.New("peeked")
	tls.Server(readOnlyConn{c, io.TeeReader(c, &buf)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni, protos = h.ServerName, h.SupportedProtos
			return nil, errPeeked
		},
	}).Handshake()
	if sni == "" {
		return "", nil, nil, errors.New("no SNI")
	}
	return strings.ToLower(sni), protos, &prefixConn{c, io.MultiReader(&buf, c)}, nil
}

type readOnlyConn struct {
	net.Conn
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
