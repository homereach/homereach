package relay

import (
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Limits caps what one client or device can cost the relay. The relay sees no plaintext, so all of
// this works on addresses, counts, bytes and time. Defaults are generous enough for many users behind one NAT.
type Limits struct {
	MaxConns       int64         // open TCP connections, all kinds
	IPConnRate     int           // new connections per source IP per RateWindow
	IPBrowserConns int           // open browser connections per source IP
	DeviceConnRate int           // new browser connections per device per RateWindow
	RateWindow     time.Duration //
	Idle           time.Duration // a browser stream with no bytes either way for this long is closed
	QueueWait      time.Duration // how long a browser waits for a free device stream before being closed
	// DeviceBandwidth caps bytes per second per device in each direction, shared by all its browser
	// connections, with a one-second burst. 0 is unlimited.
	DeviceBandwidth int64
}

var DefaultLimits = Limits{
	MaxConns:       50000,
	IPConnRate:     100,
	IPBrowserConns: 64,
	DeviceConnRate: 60,
	RateWindow:     10 * time.Second,
	Idle:           2 * time.Minute,
	QueueWait:      10 * time.Second,
}

// window counts events per key in fixed windows; all keys reset together, so memory stays bounded.
type window struct {
	mu    sync.Mutex
	size  time.Duration
	max   int
	start time.Time
	n     map[string]int
}

func newWindow(size time.Duration, max int) *window {
	return &window{size: size, max: max, n: map[string]int{}}
}

func (w *window) allow(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now := time.Now(); now.Sub(w.start) >= w.size {
		w.start = now
		clear(w.n)
	}
	w.n[key]++
	return w.n[key] <= w.max
}

// gauge counts open things per key.
type gauge struct {
	mu  sync.Mutex
	max int
	n   map[string]int
}

func (g *gauge) acquire(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[key] >= g.max {
		return false
	}
	g.n[key]++
	return true
}

func (g *gauge) release(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[key]--; g.n[key] <= 0 {
		delete(g.n, key)
	}
}

func ipOf(a net.Addr) string {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// usage is per-device traffic, logged hourly and when the device goes offline.
type usage struct {
	in, out, streams atomic.Int64
	inRate, outRate  *bucket // nil when DeviceBandwidth is unlimited
}

func newUsage(bandwidth int64) *usage {
	u := &usage{}
	if bandwidth > 0 {
		u.inRate, u.outRate = &bucket{rate: bandwidth}, &bucket{rate: bandwidth}
	}
	return u
}

// bucket paces writes to rate bytes per second; up to a second of unused rate can go out at once.
type bucket struct {
	mu   sync.Mutex
	rate int64
	next time.Time // when the bytes reserved so far are paid for
}

// wait reserves n bytes and sleeps until they are paid for.
func (b *bucket) wait(n int) {
	b.mu.Lock()
	now := time.Now()
	b.next = later(b.next, now.Add(-time.Second))
	b.next = b.next.Add(time.Duration(n) * time.Second / time.Duration(b.rate))
	d := b.next.Sub(now)
	b.mu.Unlock()
	time.Sleep(d) // returns at once when d <= 0
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (u *usage) log(id, when string) {
	in, out, n := u.in.Swap(0), u.out.Swap(0), u.streams.Swap(0)
	if n > 0 || in > 0 || out > 0 {
		log.Printf("device %s usage (%s): %d streams, %d bytes in, %d bytes out", id, when, n, in, out)
	}
}

// counter is an io.Writer wrapper that counts bytes and records activity.
type counter struct {
	w    io.Writer
	n    *atomic.Int64
	last *atomic.Int64
	rate *bucket // nil: unlimited
}

func (c counter) Write(p []byte) (int, error) {
	if c.rate != nil {
		c.rate.wait(len(p))
	}
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	c.last.Store(time.Now().UnixNano())
	return n, err
}

// slots hands out a device's stream slots (its HELLO max_streams). When none is free, connections
// wait; a freed slot goes to the waiter whose source IP holds the fewest slots, first come first
// served among equals. A lone client can use every slot, and a newcomer is served next.
type slots struct {
	mu      sync.Mutex
	free    int
	held    map[string]int
	waiting []*slotWaiter
}

type slotWaiter struct {
	ip    string
	ready chan struct{}
}

func newSlots(n int) *slots { return &slots{free: n, held: map[string]int{}} }

// acquire reports whether ip got a slot before timeout or done fired. The caller must release it.
func (s *slots) acquire(ip string, timeout <-chan time.Time, done <-chan struct{}) bool {
	s.mu.Lock()
	if s.free > 0 {
		s.free--
		s.held[ip]++
		s.mu.Unlock()
		return true
	}
	w := &slotWaiter{ip, make(chan struct{})}
	s.waiting = append(s.waiting, w)
	s.mu.Unlock()

	select {
	case <-w.ready:
		return true
	case <-timeout:
	case <-done:
	}
	s.mu.Lock()
	if i := slices.Index(s.waiting, w); i >= 0 {
		s.waiting = slices.Delete(s.waiting, i, i+1)
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	s.release(ip) // granted just as we gave up: pass it on
	return false
}

func (s *slots) release(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[ip]--; s.held[ip] <= 0 {
		delete(s.held, ip)
	}
	if len(s.waiting) == 0 {
		s.free++
		return
	}
	best := 0
	for i, w := range s.waiting {
		if s.held[w.ip] < s.held[s.waiting[best].ip] {
			best = i
		}
	}
	w := s.waiting[best]
	s.waiting = slices.Delete(s.waiting, best, best+1)
	s.held[w.ip]++
	close(w.ready)
}
