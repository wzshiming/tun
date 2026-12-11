// Package routes computes the destinations a TUN captures, as the prefixes to route into it.
package routes

import (
	"net/netip"

	"github.com/wzshiming/netflow/prefixes"
)

// Captured returns each family that has an address in addresses, less carved, as the fewest prefixes that cover it, sorted with IPv4 first.
// An invalid prefix of carved is skipped.
func Captured(addresses, carved []netip.Prefix) []netip.Prefix {
	var set []netip.Prefix
	var has4, has6 bool
	for _, p := range addresses {
		switch {
		case p.Addr().Is4() && !has4:
			has4 = true
			set = append(set, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		case p.Addr().Is6() && !has6:
			has6 = true
			set = append(set, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
		}
	}
	return prefixes.Difference(set, carved)
}

// DefaultBypass returns the reserved blocks a TUN leaves to the existing routes unless configured otherwise: destinations that are no host's to reach through it.
// They are whole blocks, so that carving them out of a family leaves few routes; DefaultInclude names the destinations within them that are captured all the same.
func DefaultBypass() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		// Multicast, the reserved 240.0.0.0/4 and with it the limited broadcast address.
		netip.MustParsePrefix("224.0.0.0/3"),
		// The unspecified, loopback, IPv4-compatible and IPv4-mapped addresses.
		netip.MustParsePrefix("::/8"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
}

// DefaultInclude returns the destinations within DefaultBypass that are captured unless configured otherwise: the NAT64 prefixes of RFC 6052 and RFC 8215, which lie in ::/8.
func DefaultInclude() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
	}
}
