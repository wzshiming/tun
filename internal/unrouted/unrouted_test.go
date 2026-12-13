package unrouted

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/netset"
)

func TestBlocks(t *testing.T) {
	for name, list := range map[string]func() []netip.Prefix{"Prefixes": Prefixes, "NAT64": NAT64} {
		ps := list()
		for i, p := range ps {
			if p != p.Masked() {
				t.Errorf("%s()[%d] = %v, not masked", name, i, p)
			}
			if i > 0 && ps[i-1].Addr().Is6() && p.Addr().Is4() {
				t.Errorf("%s() lists IPv4 %v after IPv6", name, p)
			}
		}
		ps[0] = netip.Prefix{}
		if list()[0] == ps[0] {
			t.Errorf("%s() shares its slice between calls", name)
		}
	}
	for _, p := range NAT64() {
		if !slices.ContainsFunc(Prefixes(), func(q netip.Prefix) bool { return q.Contains(p.Addr()) && q.Bits() <= p.Bits() }) {
			t.Errorf("Prefixes() leaves the NAT64 prefix %v out, which it says lies within ::/8", p)
		}
	}
}

// TestPrefixesLessNAT64 checks what a TUN with an address of each family captures when it carves out Prefixes less NAT64.
func TestPrefixesLessNAT64(t *testing.T) {
	addresses := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")}
	routes := netset.Families(addresses).Difference(netset.PrefixesOf(Prefixes()...).Difference(netset.PrefixesOf(NAT64()...))).Prefixes()
	contains := func(s string) bool {
		addr := netip.MustParseAddr(s)
		return slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	for _, off := range []string{"127.0.0.1", "169.254.169.254", "224.0.0.251", "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:192.0.2.1", "64:ff9a::1", "64:ff9b:2::1", "fe80::1", "ff02::1"} {
		if contains(off) {
			t.Errorf("a route contains %s, want it left off the TUN", off)
		}
	}
	for _, on := range []string{"1.1.1.1", "10.0.0.1", "64:ff9b::192.0.2.1", "64:ff9b:1::1", "100::1", "2001:db8::1"} {
		if !contains(on) {
			t.Errorf("no route contains %s, want it captured", on)
		}
	}
}
