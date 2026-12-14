package peer

import (
	"net/netip"
	"testing"
)

func TestPeerOf(t *testing.T) {
	for _, tt := range []struct{ prefix, want string }{
		{"198.18.0.1/30", "198.18.0.2"},
		{"198.18.0.2/30", "198.18.0.1"},
		{"10.0.0.254/24", "10.0.0.253"},
		{"10.0.0.0/31", "10.0.0.1"},
		{"10.0.0.1/31", "10.0.0.0"},
		{"fd00::1/64", "fd00::2"},
		{"fd00::ffff:ffff:ffff:ffff/64", "fd00::ffff:ffff:ffff:fffe"},
		{"10.0.0.1/32", "invalid IP"},
		{"fd00::1/128", "invalid IP"},
	} {
		if got := Of(netip.MustParsePrefix(tt.prefix)); got.String() != tt.want {
			t.Errorf("Of(%s) = %v, want %s", tt.prefix, got, tt.want)
		}
	}
}
