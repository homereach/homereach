package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/homereach/homereach/mux"
)

func TestWindowAndGauge(t *testing.T) {
	w := newWindow(time.Hour, 2)
	//lint:ignore SA4000 each call takes a slot: the repetition is the test
	if !w.allow("a") || !w.allow("a") || w.allow("a") || !w.allow("b") {
		t.Fatal("window: want 2 per key")
	}
	g := &gauge{max: 1, n: map[string]int{}}
	if !g.acquire("a") || g.acquire("a") || !g.acquire("b") {
		t.Fatal("gauge: want 1 per key")
	}
	g.release("a")
	if !g.acquire("a") {
		t.Fatal("gauge: release did not free a slot")
	}
}

// Two writers sharing a device's bucket get its rate between them, after a one-second burst.
func TestBucketPaces(t *testing.T) {
	b := &bucket{rate: 1 << 20} // 1 MB/s
	start := time.Now()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 24 { // 24 × 32 KB = 768 KB each, 1.5 MB in all
				b.wait(32 << 10)
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d < 400*time.Millisecond || d > 900*time.Millisecond {
		t.Fatalf("1.5 MB at 1 MB/s with a 1 s burst took %s, want about 500ms", d)
	}
	if u := newUsage(0); u.inRate != nil || u.outRate != nil {
		t.Fatal("bandwidth 0 should be unlimited")
	}
}

// relayWithSilentDevice starts a relay whose only device accepts streams and never answers.
func relayWithSilentDevice(t *testing.T, l Limits, admit func(string) bool) (addr, host string) {
	cert, leaf := selfSigned(t, "connect.test.local")
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, cert)
	r.SetLimits(l)
	r.Admit = admit
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go r.Serve(ln)

	tok, _ := store.NewToken()
	ident, identLeaf := selfSigned(t, "")
	local := mux.Hello{Window: 8192, MaxStreams: 8, MaxFrame: 8192, Pair: tok}
	c, peer, err := dialDevice(ln.Addr().String(), pool(leaf), ident, local)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, local, peer, true, nil)
	t.Cleanup(func() { s.Close() })
	go func() {
		for {
			if _, err := s.Accept(); err != nil {
				return
			}
		}
	}()
	id := DeviceID(identLeaf)
	for i := 0; !r.online(id); i++ {
		if i > 100 {
			t.Fatal("device never online")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return ln.Addr().String(), id + ".test.local"
}

// A browser that stalls (here: the device never answers its ClientHello) is cut off after Idle.
func TestIdleStreamClosed(t *testing.T) {
	l := DefaultLimits
	l.Idle = 200 * time.Millisecond
	addr, host := relayWithSilentDevice(t, l, nil)

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	err = tc.Handshake()
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("handshake ended with %v, want the relay to close an idle stream", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("closed after %s, want about %s", d, l.Idle)
	}
}

// A browser the Admit hook refuses is closed at once, before it reaches the device.
func TestAdmitRefuses(t *testing.T) {
	var asked atomic.Value
	addr, host := relayWithSilentDevice(t, DefaultLimits, func(id string) bool { asked.Store(id); return false })

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	tc.SetDeadline(time.Now().Add(5 * time.Second)) // admitted, the silent device would hold it for Idle (2 min)
	if err := tc.Handshake(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("handshake ended with %v, want the relay to close a refused browser", err)
	}
	if id, _ := asked.Load().(string); id+".test.local" != host {
		t.Fatalf("Admit asked about %q, want the device of %s", id, host)
	}
}

// Connections over the per-IP rate are closed at accept, before any TLS work.
func TestIPConnRate(t *testing.T) {
	l := DefaultLimits
	l.IPConnRate = 3
	l.RateWindow = time.Hour
	addr, _ := relayWithSilentDevice(t, l, nil) // the device connection itself uses one

	closed := 0
	for range 5 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			closed++ // admitted connections just wait for a ClientHello
		}
	}
	if closed != 3 {
		t.Fatalf("%d of 5 connections refused, want 3 (limit 3, one used by the device)", closed)
	}
}

// A device that accepts 2 streams still answers 6 simultaneous browser connections: the extra ones
// queue at the relay instead of being refused.
func TestBrowsersQueueForSmallDevice(t *testing.T) {
	r, store, addr, roots := startRelay(t, nil)
	tok, _ := store.NewToken()
	ident, identLeaf := selfSigned(t, "")
	id := DeviceID(identLeaf)
	devHello := mux.Hello{Window: 8192, MaxStreams: 2, MaxFrame: 8192, Pair: tok}
	c, relayHello, err := dialDevice(addr, roots, ident, devHello)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, devHello, relayHello, true, nil)
	defer s.Close()

	var cur, peak atomic.Int32
	serveCert, serveLeaf := selfSigned(t, id+".test.local")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := cur.Add(1)
		defer cur.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		time.Sleep(100 * time.Millisecond)
	})}
	go srv.Serve(tls.NewListener(s, &tls.Config{Certificates: []tls.Certificate{serveCert}}))
	for i := 0; !r.online(id); i++ {
		if i > 200 {
			t.Fatal("session never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, // one connection per request, like a page load's parallel fetches
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool(serveLeaf)},
	}}
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for range 6 {
		wg.Go(func() {
			resp, err := client.Get("https://" + id + ".test.local/")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode != 200 {
					err = fmt.Errorf("status %d", resp.StatusCode)
				}
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
	}
	if p := peak.Load(); p > 2 {
		t.Fatalf("device saw %d concurrent requests, declared 2", p)
	}
}

// A freed slot goes to the IP holding the fewest, not to the first in line.
func TestSlotsFairHandoff(t *testing.T) {
	s := newSlots(2)
	never := make(chan time.Time)
	//lint:ignore SA4000 each call takes a slot: the repetition is the test
	if !s.acquire("heavy", never, nil) || !s.acquire("heavy", never, nil) {
		t.Fatal("lone client could not use every slot")
	}
	got := make(chan string, 2)
	go func() { s.acquire("heavy", never, nil); got <- "heavy" }()
	for len(waiters(s)) < 1 {
		time.Sleep(time.Millisecond)
	}
	go func() { s.acquire("newcomer", never, nil); got <- "newcomer" }()
	for len(waiters(s)) < 2 {
		time.Sleep(time.Millisecond)
	}
	s.release("heavy")
	if first := <-got; first != "newcomer" {
		t.Fatalf("freed slot went to %s, want the newcomer", first)
	}
	s.release("heavy")
	if second := <-got; second != "heavy" {
		t.Fatalf("second slot went to %s", second)
	}

	// Giving up while waiting leaves no slot leaked.
	timeout := make(chan time.Time, 1)
	timeout <- time.Now()
	if s.acquire("late", timeout, nil) {
		t.Fatal("acquired with no free slot")
	}
	s.release("newcomer")
	if !s.acquire("late", never, nil) {
		t.Fatal("slot leaked after a waiter gave up")
	}
}

func waiters(s *slots) []*slotWaiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.waiting)
}
