package relay

import (
	"context"
	"time"

	"github.com/homereach/homereach/mux"
)

// Events receives what happens on the relay: metadata only, never traffic. A hosted deployment
// records it for a dashboard; the open relay leaves it nil. Methods are called on the relay's own
// goroutines and must return quickly (hand off to a channel, drop if full): a slow hook slows the relay.
type Events interface {
	Online(DeviceInfo)
	Offline(deviceID string, reason error)
	StreamEnded(deviceID string, s StreamStats)
	CertIssued(deviceID string)
}

// DeviceInfo describes a device session as it comes online.
type DeviceInfo struct {
	ID         string
	Remote     string // the device's public address, as seen by the relay
	Software   string // HELLO "sw"
	MaxStreams uint32
	Since      time.Time
}

// StreamStats describes one browser connection that reached a device.
type StreamStats struct {
	In, Out  int64         // bytes browser → device, device → browser
	Queued   time.Duration // time spent waiting for a free device stream
	Duration time.Duration // from stream open to close
}

// Unpair removes a device from the store and ends its live session now, with GOAWAY unauthorized,
// so it stops reconnecting. Its certificate is revoked within a minute, as are those of devices removed
// directly in the store, whose sessions also end within a minute.
func (r *Relay) Unpair(ctx context.Context, id string) error {
	if err := r.store.RemoveDevice(ctx, id); err != nil {
		return err
	}
	r.mu.Lock()
	s := r.sessions[id]
	r.mu.Unlock()
	if s != nil {
		s.GoAway(mux.GoUnauthorized)
	}
	return nil
}
