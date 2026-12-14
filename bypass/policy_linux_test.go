//go:build linux

package bypass

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/defaultroute/netlink"
)

// TestDefaultInterfaceFollowsPolicyRoutingInNetns builds, in a new network namespace, a main-table default on main0 and a rule sending every lookup to a table whose default is on policy0.
func TestDefaultInterfaceFollowsPolicyRoutingInNetns(t *testing.T) {
	err := netlink.InNewNetns(func() {
		index := map[string]int{}
		for _, pair := range [][2]string{{"main0", "main1"}, {"policy0", "policy1"}, {"tun0", "tun1"}} {
			if err := netlink.AddVeth(pair[0], pair[1]); err != nil {
				t.Errorf("AddVeth(%s, %s): %v", pair[0], pair[1], err)
				return
			}
			for _, name := range pair {
				iface, err := net.InterfaceByName(name)
				if err == nil {
					err = netlink.SetUp(iface.Index)
				}
				if err != nil {
					t.Errorf("bringing %s up: %v", name, err)
					return
				}
				index[name] = iface.Index
			}
		}
		check := func(when, want string) {
			t.Helper()
			if iface, err := defaultroute.Interface("ip4"); err != nil || iface.Name != want {
				t.Errorf("defaultroute.Interface(ip4) %s = %+v, %v; want %s", when, iface, err, want)
			}
		}
		if _, err := defaultroute.Interface("ip4"); !errors.Is(err, defaultroute.ErrNoDefaultRoute) {
			t.Errorf("defaultroute.Interface(ip4) without routes = %v, want defaultroute.ErrNoDefaultRoute", err)
		}
		def := netip.MustParsePrefix("0.0.0.0/0")
		if err := netlink.AddRoute(index["main0"], def, unix.RT_TABLE_MAIN); err != nil {
			t.Errorf("AddRoute(main0): %v", err)
		}
		check("with only the main table's default", "main0")
		if err := netlink.AddRoute(index["policy0"], def, 1000); err != nil {
			t.Errorf("AddRoute(policy0, table 1000): %v", err)
		}
		if err := netlink.AddRule(netlink.Rule{Table: 1000, Priority: 100, SuppressPrefixlen: -1}); err != nil {
			t.Errorf("AddRule: %v", err)
		}
		check("with a rule to table 1000", "policy0")
		// Capture routes narrower than the default of the table the rule reaches make the kernel's answer tun0; the main table's default is used then.
		for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if err := netlink.AddRoute(index["tun0"], netip.MustParsePrefix(p), 1000); err != nil {
				t.Errorf("AddRoute(%s, tun0): %v", p, err)
			}
		}
		check("with capture routes on tun0", "main0")
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}
