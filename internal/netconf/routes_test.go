package netconf

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/tun/internal/unrouted"
)

// ttSet returns the addresses of add less those of remove as the fewest prefixes that cover them, sorted with IPv4 first.
// It works its way down from each whole family, halving a prefix that is partly covered, which is not how netset gets there.
func ttSet(add, remove []netip.Prefix) []netip.Prefix {
	masked := func(ps []netip.Prefix) []netip.Prefix {
		ps = slices.Clone(ps)
		for i, p := range ps {
			ps[i] = p.Masked()
		}
		return ps
	}
	add, remove = masked(add), masked(remove)
	return slices.Concat(ttCover(netip.MustParsePrefix("0.0.0.0/0"), add, remove), ttCover(netip.MustParsePrefix("::/0"), add, remove))
}

// ttCover returns the part of p that add covers and remove does not.
func ttCover(p netip.Prefix, add, remove []netip.Prefix) []netip.Prefix {
	covers := func(q netip.Prefix) bool { return q.Bits() <= p.Bits() && q.Overlaps(p) }
	within := func(q netip.Prefix) bool { return q.Bits() > p.Bits() && q.Overlaps(p) }
	switch {
	case slices.ContainsFunc(remove, covers):
		return nil
	case slices.ContainsFunc(add, covers):
		if !slices.ContainsFunc(remove, within) {
			return []netip.Prefix{p}
		}
	case !slices.ContainsFunc(add, within):
		return nil
	}
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	upper, _ := netip.AddrFromSlice(b)
	lo, hi := netip.PrefixFrom(p.Addr(), p.Bits()+1), netip.PrefixFrom(upper, p.Bits()+1)
	l, h := ttCover(lo, add, remove), ttCover(hi, add, remove)
	if slices.Equal(l, []netip.Prefix{lo}) && slices.Equal(h, []netip.Prefix{hi}) {
		return []netip.Prefix{p}
	}
	return slices.Concat(l, h)
}

func ttSplit(routes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range routes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func TestCaptureRoutesAreRoutesMinusSubnets(t *testing.T) {
	v4, v6 := ttSplit(CaptureRoutes(ttDefaultConfig()).Prefixes())
	ownSubnets := ttPrefixes("198.18.0.0/30", "fd00:6a77:7761::/64")
	for _, tc := range []struct {
		family string
		routes []netip.Prefix
		want   []netip.Prefix
	}{
		{"IPv4", v4, ttSet(ttPrefixes("0.0.0.0/0"), slices.Concat(ttBypass, ownSubnets))},
		{"IPv6", v6, ttSet(ttPrefixes("::/0"), slices.Concat(ttBypass, ownSubnets))},
	} {
		if got := ttSet(tc.routes, nil); !slices.Equal(got, tc.want) {
			t.Errorf("%s routes = %v\nwant the set %v", tc.family, tc.routes, tc.want)
		}
	}
}

// Routes of whole families are installed as they are, and capture everything but the device's own subnets.
func TestRoutesOfWholeFamilies(t *testing.T) {
	cfg := Config{Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"), Routes: ttPrefixes("0.0.0.0/0", "::/0")}
	want := ttSet(ttPrefixes("0.0.0.0/0", "::/0"), ttPrefixes("198.18.0.0/30", "fd00:6a77:7761::/64"))
	if got := ttSet(CaptureRoutes(cfg).Prefixes(), nil); !slices.Equal(got, want) {
		t.Errorf("CaptureRoutes = %v\nwant the set %v", CaptureRoutes(cfg).Prefixes(), want)
	}
	if got, want := installRoutes(cfg), ttPrefixes("0.0.0.0/0", "::/0"); !slices.Equal(got, want) {
		t.Errorf("installRoutes = %v, want %v", got, want)
	}
}

// Routes need not cover a family: what they leave out stays with the existing routes.
func TestRoutesOfPartOfAFamily(t *testing.T) {
	cfg := Config{Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"), Routes: ttPrefixes("10.0.0.0/8", "2001:db8::/32")}
	if got, want := CaptureRoutes(cfg).Prefixes(), ttPrefixes("10.0.0.0/8", "2001:db8::/32"); !slices.Equal(got, want) {
		t.Errorf("CaptureRoutes = %v, want %v", got, want)
	}
	if got, want := installRoutes(cfg), ttPrefixes("10.0.0.0/8", "2001:db8::/32"); !slices.Equal(got, want) {
		t.Errorf("installRoutes = %v, want %v", got, want)
	}
}

// No routes capture nothing but the device's own subnets, which its addresses route.
func TestNoRoutesCaptureNothing(t *testing.T) {
	cfg := Config{Addresses: ttPrefixes("198.18.0.1/30")}
	if got := CaptureRoutes(cfg).Prefixes(); len(got) != 0 {
		t.Errorf("CaptureRoutes = %v, want none", got)
	}
	if got := installRoutes(cfg); len(got) != 0 {
		t.Errorf("installRoutes = %v, want none", got)
	}
}

// Overlapping and adjacent routes are installed as the fewest disjoint prefixes.
func TestInstallRoutesMergeOverlappingAndAdjacentRoutes(t *testing.T) {
	cfg := Config{
		Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"),
		Routes:    ttPrefixes("10.1.0.0/16", "10.0.0.0/9", "10.128.0.0/9", "11.0.0.0/8", "2001:db8:1::/48", "2001:db8::/48", "1.2.3.4/24"),
	}
	if got, want := installRoutes(cfg), ttPrefixes("1.2.3.0/24", "10.0.0.0/7", "2001:db8::/47"); !slices.Equal(got, want) {
		t.Errorf("installRoutes = %v, want %v", got, want)
	}
}

// A capture of everything must stay a handful of routes: Open adds each with a command of its own on Linux and macOS.
func TestRoutesOfTheDefaultBlocksAreFew(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Routes = netset.Families(cfg.Addresses).Difference(netset.PrefixesOf(unrouted.Prefixes()...).Difference(netset.PrefixesOf(unrouted.NAT64()...))).Prefixes()
	if got := installRoutes(cfg); len(got) > 40 {
		t.Errorf("installRoutes returned %d routes, want at most 40: %v", len(got), got)
	}
}

func TestInstallRoutesAreCaptureRoutesPlusOwnSubnets(t *testing.T) {
	cfg := ttDefaultConfig()
	ownSubnets := ttPrefixes("198.18.0.0/30", "fd00:6a77:7761::/64")
	want := ttSet(slices.Concat(CaptureRoutes(cfg).Prefixes(), ownSubnets), ttBypass)
	if got := ttSet(installRoutes(cfg), ttBypass); !slices.Equal(got, want) {
		t.Errorf("installRoutes = %v\nwant the set %v", installRoutes(cfg), want)
	}
}

// The address already routes its subnet into the TUN, and adding that very route again fails with "File exists".
func TestInstallRoutesLeaveASubnetRouteToItsAddress(t *testing.T) {
	cfg := Config{
		Addresses: ttPrefixes("10.0.0.1/8", "fd00:6a77:7761::1/64"),
		Routes:    ttPrefixes("10.0.0.0/8", "12.0.0.0/6", "fd00:6a77:7761::/64", "2001:db8::/32"),
	}
	if got, want := installRoutes(cfg), ttPrefixes("12.0.0.0/6", "2001:db8::/32"); !slices.Equal(got, want) {
		t.Errorf("installRoutes = %v, want %v", got, want)
	}
}

func TestCaptureRoutesAreSortedDisjointMaskedPrefixes(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Routes = slices.Concat(ttPrefixes("::/1", "10.1.2.3/16"), cfg.Routes)
	routes := CaptureRoutes(cfg).Prefixes()
	if len(routes) == 0 {
		t.Fatal("CaptureRoutes returned no routes for the default config")
	}
	for i, p := range routes {
		if !p.IsValid() || p != p.Masked() {
			t.Errorf("route %d = %v, want a valid masked prefix", i, p)
		}
		if i > 0 && !routes[i-1].Addr().Less(p.Addr()) {
			t.Errorf("route %d = %v does not sort after route %d = %v; want IPv4 then IPv6, ascending", i, p, i-1, routes[i-1])
		}
		for j, q := range routes[:i] {
			if p.Overlaps(q) {
				t.Errorf("route %d = %v overlaps route %d = %v", i, p, j, q)
			}
		}
	}
}

// installRoutes gives the same set as ttSet does, in the fewest prefixes.
func TestInstallRoutesAreTheFewestPrefixesOfRoutes(t *testing.T) {
	for _, set := range [][]netip.Prefix{
		nil,
		ttPrefixes("0.0.0.0/1", "128.0.0.0/1"),
		ttPrefixes("0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/3"),
		ttPrefixes("::/1", "8000::/1", "0.0.0.0/1"),
		ttPrefixes("10.0.0.0/8", "10.0.0.0/8", "10.2.0.0/16", "11.0.0.0/8", "9.0.0.0/8", "8.0.0.0/8"),
		slices.Concat(ttBypass, ttPrefixes("192.168.1.1/24")),
		ttRoutes(ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")),
	} {
		cfg := Config{Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"), Routes: set}
		if got, want := installRoutes(cfg), ttSet(set, nil); !slices.Equal(got, want) {
			t.Errorf("installRoutes of %v = %v, want %v", set, got, want)
		}
	}
}
