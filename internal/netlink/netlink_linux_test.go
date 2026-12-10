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

// ttInNetns runs fn in a new network namespace, skipping t when the process may not create one.
func ttInNetns(t *testing.T, fn func()) {
	t.Helper()
	if err := InNewNetns(fn); err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

func TestConfiguresLoopbackAndRouteGetMatchesFIBEntry(t *testing.T) {
	ttInNetns(t, func() {
		lo, err := net.InterfaceByName("lo")
		if err != nil {
			t.Errorf("InterfaceByName(lo): %v", err)
			return
		}
		if err := SetUp(lo.Index); err != nil {
			t.Errorf("SetUp(lo): %v", err)
			return
		}
		if lo, err = net.InterfaceByIndex(lo.Index); err != nil || lo.Flags&net.FlagUp == 0 {
			t.Errorf("lo after SetUp = %+v, %v; want it up", lo, err)
		}
		a := netip.MustParsePrefix("10.9.0.1/24")
		if err := AddAddress(lo.Index, a); err != nil {
			t.Errorf("AddAddress(%s): %v", a, err)
		}
		if err := AddAddress(lo.Index, a); !errors.Is(err, unix.EEXIST) {
			t.Errorf("AddAddress(%s) again = %v, want EEXIST", a, err)
		}
		addrs, _ := lo.Addrs()
		found := false
		for _, addr := range addrs {
			found = found || addr.String() == a.String()
		}
		if !found {
			t.Errorf("lo holds %v, want %s among them", addrs, a)
		}
		if _, err := RouteGet(netip.MustParseAddr("1.1.1.1")); !errors.Is(err, unix.ENETUNREACH) {
			t.Errorf("RouteGet(1.1.1.1) without routes = %v, want ENETUNREACH", err)
		}
		p := netip.MustParsePrefix("198.18.0.0/15")
		if err := AddRoute(lo.Index, p, unix.RT_TABLE_MAIN); err != nil {
			t.Errorf("AddRoute(%s): %v", p, err)
		}
		if err := AddRoute(lo.Index, p, unix.RT_TABLE_MAIN); !errors.Is(err, unix.EEXIST) {
			t.Errorf("AddRoute(%s) again = %v, want EEXIST", p, err)
		}
		r, err := RouteGet(netip.MustParseAddr("198.18.0.9"))
		if want := (Route{Bits: 15, Type: unix.RTN_UNICAST, Index: lo.Index}); err != nil || r != want {
			t.Errorf("RouteGet(198.18.0.9) = %+v, %v; want %+v", r, err, want)
		}
		// A default route in a table above 255 needs RTA_TABLE; with no rule pointing at it, lookups never reach it.
		if err := AddRoute(lo.Index, netip.MustParsePrefix("0.0.0.0/0"), 1000); err != nil {
			t.Errorf("AddRoute(0.0.0.0/0, table 1000): %v", err)
		}
		if _, err := RouteGet(netip.MustParseAddr("1.1.1.1")); !errors.Is(err, unix.ENETUNREACH) {
			t.Errorf("RouteGet(1.1.1.1) with a default only in an unused table = %v, want ENETUNREACH", err)
		}
		if err := AddRoute(lo.Index, netip.MustParsePrefix("0.0.0.0/0"), unix.RT_TABLE_MAIN); err != nil {
			t.Errorf("AddRoute(0.0.0.0/0): %v", err)
		}
		r, err = RouteGet(netip.MustParseAddr("1.1.1.1"))
		if want := (Route{Bits: 0, Type: unix.RTN_UNICAST, Index: lo.Index}); err != nil || r != want {
			t.Errorf("RouteGet(1.1.1.1) = %+v, %v; want %+v", r, err, want)
		}
	})
}

func ttHasIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

func TestRouteGetFollowsPolicyRuleToDefaultInOtherTable(t *testing.T) {
	ttInNetns(t, func() {
		index := map[string]int{}
		for _, pair := range [][2]string{{"main0", "main1"}, {"policy0", "policy1"}} {
			if err := AddVeth(pair[0], pair[1]); err != nil {
				t.Errorf("AddVeth(%s, %s): %v", pair[0], pair[1], err)
				return
			}
		}
		for _, name := range []string{"main0", "main1", "policy0", "policy1"} {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Errorf("InterfaceByName(%s): %v", name, err)
				return
			}
			if err := SetUp(iface.Index); err != nil {
				t.Errorf("SetUp(%s): %v", name, err)
			}
			index[name] = iface.Index
		}
		for _, family := range []struct {
			v6    bool
			fam   byte
			def   string
			probe string
		}{
			{false, unix.AF_INET, "0.0.0.0/0", "1.1.1.1"},
			{true, unix.AF_INET6, "::/0", "2606:4700::1111"},
		} {
			if family.v6 && !ttHasIPv6() {
				t.Log("skipping IPv6: the kernel has no IPv6")
				continue
			}
			def := netip.MustParsePrefix(family.def)
			if err := AddRoute(index["main0"], def, unix.RT_TABLE_MAIN); err != nil {
				t.Errorf("AddRoute(%s, main): %v", def, err)
			}
			if err := AddRoute(index["policy0"], def, 1000); err != nil {
				t.Errorf("AddRoute(%s, 1000): %v", def, err)
			}
			probe := netip.MustParseAddr(family.probe)
			if r, err := RouteGet(probe); err != nil || r.Index != index["main0"] {
				t.Errorf("RouteGet(%s) before the rule = %+v, %v; want the main table's default on main0", probe, r, err)
			}
			if err := AddRule(family.fam, 1000, 100); err != nil {
				t.Errorf("AddRule(table 1000): %v", err)
			}
			if r, err := RouteGet(probe); err != nil || r.Index != index["policy0"] || r.Bits != 0 {
				t.Errorf("RouteGet(%s) after the rule = %+v, %v; want the table-1000 default on policy0", probe, r, err)
			}
		}
	})
}

func TestAppendAttrPadsAndAttrsReadsBack(t *testing.T) {
	b := appendAttr(nil, 1, []byte{0xaa})
	b = appendAttr(b, 2, []byte{1, 2, 3, 4})
	if len(b) != 8+8 {
		t.Fatalf("len = %d, want 16: a 5-byte attribute pads to 8", len(b))
	}
	var got []string
	for typ, value := range attrs(append(b, 0xff, 0xff)) {
		got = append(got, string(rune('0'+typ))+":"+string(rune('0'+len(value))))
	}
	if len(got) != 2 || got[0] != "1:1" || got[1] != "2:4" {
		t.Errorf("attrs = %q, want [1:1 2:4], ignoring the truncated tail", got)
	}
}
