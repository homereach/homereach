package device

import (
	"net/netip"
	"testing"
)

func TestFilteredPermits(t *testing.T) {
	p := func(s ...string) (ps []netip.Prefix) {
		for _, x := range s {
			ps = append(ps, netip.MustParsePrefix(x))
		}
		return
	}
	cases := []struct {
		l      filtered
		remote string
		want   bool
	}{
		{filtered{}, "203.0.113.5:443", true},
		{filtered{}, "garbage", true},
		{filtered{block: p("203.0.113.0/24")}, "203.0.113.5:1", false},
		{filtered{block: p("203.0.113.0/24")}, "198.51.100.1:1", true},
		{filtered{allow: p("198.51.100.0/24")}, "198.51.100.1:1", true},
		{filtered{allow: p("198.51.100.0/24")}, "203.0.113.5:1", false},
		{filtered{allow: p("198.51.100.0/24")}, "garbage", false},
		{filtered{allow: p("198.51.100.0/24"), block: p("198.51.100.7/32")}, "198.51.100.7:1", false},
		{filtered{allow: p("198.51.100.0/24")}, "[::ffff:198.51.100.1]:1", true},
		{filtered{allow: p("2001:db8::/32")}, "[2001:db8::1]:1", true},
	}
	for _, c := range cases {
		if got := c.l.permits(c.remote); got != c.want {
			t.Errorf("allow=%v block=%v %s: got %v", c.l.allow, c.l.block, c.remote, got)
		}
	}
}
