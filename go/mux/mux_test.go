package mux

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// pair connects a relay-side and a device-side session over an in-memory pipe.
func pair(t *testing.T, deviceWindow uint32) (relay, device *Session) {
	a, b := net.Pipe()
	rh := Hello{Window: 1 << 16, MaxStreams: 8, MaxFrame: MinFrame}
	dh := Hello{Window: deviceWindow, MaxStreams: 8, MaxFrame: MinFrame}
	relay = NewSession(a, rh, dh, false, nil)
	device = NewSession(b, dh, rh, true, nil)
	t.Cleanup(func() { relay.Close(); device.Close() })
	return relay, device
}

func TestStreamDeadlines(t *testing.T) {
	relay, device := pair(t, 1)
	rs, err := relay.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := device.Accept()
	if err != nil {
		t.Fatal(err)
	}

	// Read deadline: nothing arrives, so Read times out about when asked, as a net.Error timeout.
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read: %v, want a deadline timeout", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("read timed out after %s", d)
	}

	// Clearing it makes the stream usable again.
	c.SetReadDeadline(time.Time{})
	go rs.Write([]byte("x"))
	b := make([]byte, 1)
	if n, err := c.Read(b); n != 1 || err != nil {
		t.Fatalf("read after clearing deadline: %d %v", n, err)
	}

	// Write deadline: the device granted 1 byte of credit and never reads, so the second byte waits.
	rs.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := rs.Write([]byte("ab")); n != 1 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write: %d %v, want 1 byte then a deadline timeout", n, err)
	}

	// A deadline already in the past fails at once.
	c.SetReadDeadline(time.Now().Add(-time.Second))
	if _, err := c.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("past deadline: %v", err)
	}
}
