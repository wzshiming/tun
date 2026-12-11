//go:build linux

package netlink

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// ttRuleLink brings up veth pair name and its peer in the current namespace, addresses on name, and returns name's index.
func ttRuleLink(t *testing.T, name, peer string, addrs ...string) int {
	t.Helper()
	if err := AddVeth(name, peer); err != nil {
		t.Fatalf("AddVeth(%s, %s): %v", name, peer, err)
	}
	index := 0
	for _, n := range []string{name, peer} {
		iface, err := net.InterfaceByName(n)
		if err != nil {
			t.Fatalf("InterfaceByName(%s): %v", n, err)
		}
		if n == name {
			index = iface.Index
			for _, a := range addrs {
				if netip.MustParsePrefix(a).Addr().Is6() && !ttHasIPv6() {
					continue
				}
				if err := AddAddress(iface.Index, netip.MustParsePrefix(a)); err != nil {
					t.Fatalf("AddAddress(%s, %s): %v", n, a, err)
				}
			}
		}
		if err := SetUp(iface.Index); err != nil {
			t.Fatalf("SetUp(%s): %v", n, err)
		}
	}
	return index
}

// TestRuleSendsLookupsWithoutSourceToTable checks the rules policy routing captures with: an IPv4 rule from 0.0.0.0/32 takes the lookups of sockets with no source address yet,
// and an IPv6 rule from an address takes them when the route its table gives would have the socket use that address.
func TestRuleSendsLookupsWithoutSourceToTable(t *testing.T) {
	ttInNetns(t, func() {
		v6 := ttHasIPv6()
		if v6 {
			// Without duplicate address detection the IPv6 addresses serve as sources at once.
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/default/accept_dad", []byte("0"), 0o644); err != nil {
				t.Fatalf("turning off DAD: %v", err)
			}
		}
		capture := ttRuleLink(t, "cap0", "cap1", "198.18.0.1/30", "fd00:6a77:7761::1/64")
		phys := ttRuleLink(t, "phys0", "phys1", "192.0.2.2/24", "2001:db8::2/64")
		const table = 1000
		for _, r := range []struct {
			index int
			p     string
			table int
		}{
			{phys, "0.0.0.0/0", unix.RT_TABLE_MAIN},
			{phys, "::/0", unix.RT_TABLE_MAIN},
			{capture, "1.0.0.0/8", table},
			{capture, "2606::/16", table},
		} {
			if netip.MustParsePrefix(r.p).Addr().Is6() && !v6 {
				continue
			}
			if err := AddRoute(r.index, netip.MustParsePrefix(r.p), r.table); err != nil {
				t.Fatalf("AddRoute(%s, table %d): %v", r.p, r.table, err)
			}
		}
		for _, tc := range []struct {
			ipv6     bool
			probe    string
			src, off string
		}{
			{false, "1.1.1.1", "0.0.0.0/32", "192.0.2.2/32"},
			{true, "2606:4700::1111", "fd00:6a77:7761::1/128", "2001:db8::2/128"},
		} {
			if tc.ipv6 && !v6 {
				continue
			}
			probe := netip.MustParseAddr(tc.probe)
			via := func(want int, when string) {
				t.Helper()
				if r, err := RouteGet(probe); err != nil || r.Index != want {
					t.Errorf("RouteGet(%s) %s = %+v, %v; want out of index %d", probe, when, r, err, want)
				}
			}
			via(phys, "before any rule")
			// A rule from another source leaves a lookup without one alone.
			off := Rule{IPv6: tc.ipv6, Priority: 100, Src: netip.MustParsePrefix(tc.off), Table: table, SuppressPrefixlen: -1}
			if err := AddRule(off); err != nil {
				t.Fatalf("AddRule(%+v): %v", off, err)
			}
			via(phys, "with a rule from "+tc.off)
			on := Rule{IPv6: tc.ipv6, Priority: 100, Src: netip.MustParsePrefix(tc.src), Table: table, SuppressPrefixlen: -1}
			if err := AddRule(on); err != nil {
				t.Fatalf("AddRule(%+v): %v", on, err)
			}
			via(capture, "with a rule from "+tc.src)
			if err := AddRule(on); !errors.Is(err, unix.EEXIST) {
				t.Errorf("AddRule(%+v) again = %v, want EEXIST", on, err)
			}
			for _, r := range []Rule{on, off} {
				if err := DeleteRule(r); err != nil {
					t.Errorf("DeleteRule(%+v): %v", r, err)
				}
			}
			via(phys, "once the rules are deleted")
			if err := DeleteRule(on); !errors.Is(err, unix.ENOENT) {
				t.Errorf("DeleteRule(%+v) again = %v, want ENOENT", on, err)
			}
			for _, c := range []struct {
				table, except int
				want          bool
			}{{table, 0, true}, {table, phys, true}, {table, capture, false}, {table + 1, 0, false}} {
				if has, err := TableHasRoutes(tc.ipv6, c.table, c.except); err != nil || has != c.want {
					t.Errorf("TableHasRoutes(%t, %d, except %d) = %t, %v; want %t", tc.ipv6, c.table, c.except, has, err, c.want)
				}
			}
		}
	})
}

// TestRuleSuppressAndInvertedIIF checks the other two selectors: a lookup of main that refuses its default lets a later rule decide, and "not iif lo" takes forwarded packets only.
func TestRuleSuppressAndInvertedIIF(t *testing.T) {
	ttInNetns(t, func() {
		capture := ttRuleLink(t, "cap0", "cap1", "198.18.0.1/30")
		phys := ttRuleLink(t, "phys0", "phys1", "192.0.2.2/24")
		if err := AddRoute(phys, netip.MustParsePrefix("0.0.0.0/0"), unix.RT_TABLE_MAIN); err != nil {
			t.Fatal(err)
		}
		if err := AddRoute(capture, netip.MustParsePrefix("1.0.0.0/8"), 1000); err != nil {
			t.Fatal(err)
		}
		forwarded := Rule{Priority: 101, IIF: "lo", Invert: true, Table: 1000, SuppressPrefixlen: -1}
		if err := AddRule(forwarded); err != nil {
			t.Fatalf("AddRule(%+v): %v", forwarded, err)
		}
		// RouteGet asks as this host's own socket would, which comes from lo.
		if r, err := RouteGet(netip.MustParseAddr("1.1.1.1")); err != nil || r.Index != phys {
			t.Errorf("RouteGet(1.1.1.1) with only a rule for forwarded packets = %+v, %v; want out of phys0", r, err)
		}
		all := Rule{Priority: 101, Table: 1000, SuppressPrefixlen: -1}
		suppress := Rule{Priority: 100, Table: unix.RT_TABLE_MAIN, SuppressPrefixlen: 0}
		for _, r := range []Rule{suppress, all} {
			if err := AddRule(r); err != nil {
				t.Fatalf("AddRule(%+v): %v", r, err)
			}
		}
		if r, err := RouteGet(netip.MustParseAddr("1.1.1.1")); err != nil || r.Index != capture {
			t.Errorf("RouteGet(1.1.1.1) past main's suppressed default = %+v, %v; want out of cap0", r, err)
		}
		// main's narrower route wins over the table the next rule names.
		if err := AddRoute(phys, netip.MustParsePrefix("1.1.1.0/24"), unix.RT_TABLE_MAIN); err != nil {
			t.Fatal(err)
		}
		if r, err := RouteGet(netip.MustParseAddr("1.1.1.1")); err != nil || r.Index != phys || r.Bits != 24 {
			t.Errorf("RouteGet(1.1.1.1) with main's 1.1.1.0/24 = %+v, %v; want that route out of phys0", r, err)
		}
		// A deletion matches every rule whose selectors include the ones it names, so the rule with the most goes first.
		for _, r := range []Rule{forwarded, all, suppress} {
			if err := DeleteRule(r); err != nil {
				t.Errorf("DeleteRule(%+v): %v", r, err)
			}
		}
	})
}
