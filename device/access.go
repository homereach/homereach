package device

import (
	"net"
	"net/netip"
)

// filtered drops browser streams by the address the relay reported in OPEN, before the TLS
// handshake, so a refused visitor costs the device no handshake.
type filtered struct {
	net.Listener
	allow, block []netip.Prefix
}

func (l filtered) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || l.permits(c.RemoteAddr().String()) {
			return c, err
		}
		c.Close()
	}
}

// permits applies Block first, then Allow when it is set. An address that does not parse passes
// only when there is no allow list.
func (l filtered) permits(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return len(l.allow) == 0
	}
	ip := ap.Addr().Unmap()
	if contains(l.block, ip) {
		return false
	}
	return len(l.allow) == 0 || contains(l.allow, ip)
}

func contains(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
