package device

import (
	"net/netip"

	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/tun/internal/netconf"
)

func ttDefaultConfig() netconf.Config {
	return netconf.Config{
		Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"),
		MTU:       1500,
		Routes:    ttRoutes(ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")),
	}
}

// ttBypass is what the routes of ttRoutes leave to the existing routes.
var ttBypass = ttPrefixes("192.168.0.0/16", "10.0.0.0/8", "fe80::/64", "fd00::/8")

// ttRoutes returns the routes of the test configs of addresses: each of their families less ttBypass.
func ttRoutes(addresses []netip.Prefix) []netip.Prefix {
	return netset.Families(addresses).Difference(netset.PrefixesOf(ttBypass...)).Prefixes()
}

func ttPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}
