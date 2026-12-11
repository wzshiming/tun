// Package unrouted names the destinations tun leaves alone by default: the blocks no route reaches.
//
// The TUN takes destinations through routes, so a narrower route, a LAN's or a VPN's, keeps its destinations by longest prefix match without being listed;
// what has to be listed is only what a route to the TUN would wrongly take, the addresses that are no host's to reach through a route at all.
package unrouted

import "net/netip"

// Prefixes returns the blocks of addresses that are no host's to reach through a route, IPv4 first: loopback, link-local and multicast,
// with the reserved 240.0.0.0/4 and the limited broadcast address, and in IPv6 the unspecified, loopback, IPv4-compatible and IPv4-mapped addresses of ::/8.
//
// They are whole blocks, so that carving them out of a family leaves few prefixes; NAT64 names the destinations within ::/8 that are routed all the same.
// Each call returns a slice of its own.
func Prefixes() []netip.Prefix {
	return mustParse(
		"127.0.0.0/8",
		"169.254.0.0/16",
		"224.0.0.0/3",
		"::/8",
		"fe80::/10",
		"ff00::/8",
	)
}

// NAT64 returns the NAT64 prefixes of RFC 6052 and RFC 8215, through which an IPv6-only network reaches the IPv4 Internet. Each call returns a slice of its own.
func NAT64() []netip.Prefix {
	return mustParse(
		"64:ff9b::/96",
		"64:ff9b:1::/48",
	)
}

func mustParse(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, s := range s {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}
