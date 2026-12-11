//go:build linux

package bypass

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/netlink"
)

const (
	ttAny6    = "00000000000000000000000000000000"
	ttRouter6 = "fe800000000000000000000000000001"
)

// ttRoute4 renders /proc/net/route: the header, then rows, each padded to 127 columns as the kernel does.
func ttRoute4(rows ...string) io.Reader {
	var b strings.Builder
	for _, row := range append([]string{"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"}, rows...) {
		fmt.Fprintf(&b, "%-127s\n", row)
	}
	return strings.NewReader(b.String())
}

// ttRow4 is one /proc/net/route row; addresses and masks are the kernel's little-endian hex.
func ttRow4(iface, dst, gateway, flags, metric, mask string) string {
	return strings.Join([]string{iface, dst, gateway, flags, "0", "0", metric, mask, "0", "0", "0"}, "\t")
}

// ttRow6 is one /proc/net/ipv6_route line as the kernel prints it: hex metric and flags, dev right-aligned.
func ttRow6(dst string, dstLen int, nexthop string, metric, flags uint32, dev string) string {
	return fmt.Sprintf("%s %02x %s 00 %s %08x 00000001 00000000 %08x %8s\n", dst, dstLen, ttAny6, nexthop, metric, flags, dev)
}

func ttRoute6(lines ...string) io.Reader { return strings.NewReader(strings.Join(lines, "")) }

func TestParseRoute4PicksLowestMetricDefault(t *testing.T) {
	got, err := parseRoute4(ttRoute4(
		ttRow4("wlan0", "00000000", "0101A8C0", "0003", "600", "00000000"),
		ttRow4("eth0", "00000000", "0100000A", "0003", "100", "00000000"),
		ttRow4("eth0", "0000000A", "00000000", "0001", "100", "000000FF"),
	))
	if err != nil || got != "eth0" {
		t.Errorf("parseRoute4 = (%q, %v), want (\"eth0\", nil): the metric-100 default beats the earlier metric-600 one", got, err)
	}
}

func TestParseRoute4WithoutDefaultReturnsErrNoDefaultRoute(t *testing.T) {
	tests := []struct {
		name string
		rows []string
	}{
		{"header only", nil},
		{"subnet and 0/1 128/1 split routes only", []string{
			ttRow4("eth0", "0000000A", "00000000", "0001", "100", "000000FF"),
			ttRow4("tun0", "00000000", "00000000", "0001", "0", "00000080"),
			ttRow4("tun0", "00000080", "00000000", "0001", "0", "00000080"),
		}},
		{"default not up", []string{ttRow4("eth0", "00000000", "0100000A", "0002", "100", "00000000")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseRoute4(ttRoute4(tc.rows...)); !errors.Is(err, ErrNoDefaultRoute) {
				t.Errorf("parseRoute4 = (%q, %v), want ErrNoDefaultRoute", got, err)
			}
		})
	}
}

func TestParseRoute4SkipsMalformedRows(t *testing.T) {
	got, err := parseRoute4(ttRoute4(
		"bad0\t00000000\t0101A8C0",
		ttRow4("bad1", "00000000", "0101A8C0", "0003", "QQ", "00000000"),
		ttRow4("eth0", "00000000", "0100000A", "0003", "100", "00000000"),
	))
	if err != nil || got != "eth0" {
		t.Errorf("parseRoute4 = (%q, %v), want (\"eth0\", nil) past a truncated row and a bad-metric row", got, err)
	}
}

func TestParseRoute6PicksLowestMetricDefault(t *testing.T) {
	got, err := parseRoute6(ttRoute6(
		ttRow6(ttAny6, 0, ttRouter6, 600, 0x00450003, "wlan0"),
		ttRow6(ttAny6, 0, ttRouter6, 100, 0x00450003, "eth0"),
		ttRow6("fe800000000000000000000000000000", 64, ttAny6, 256, 0x00000001, "eth0"),
		ttRow6(ttAny6, 0, ttAny6, 0xffffffff, 0x00200200, "lo"),
	))
	if err != nil || got != "eth0" {
		t.Errorf("parseRoute6 = (%q, %v), want (\"eth0\", nil): the metric-100 default beats the earlier metric-600 one", got, err)
	}
}

func TestParseRoute6WithoutDefaultReturnsErrNoDefaultRoute(t *testing.T) {
	tests := []struct {
		name  string
		lines []string
	}{
		{"empty file", nil},
		{"link-local and ::/1 8000::/1 split routes only", []string{
			ttRow6("fe800000000000000000000000000000", 64, ttAny6, 256, 0x00000001, "eth0"),
			ttRow6(ttAny6, 1, ttAny6, 1024, 0x00000001, "tun0"),
			ttRow6("80000000000000000000000000000000", 1, ttAny6, 1024, 0x00000001, "tun0"),
		}},
		{"the kernel's unreachable default on lo", []string{ttRow6(ttAny6, 0, ttAny6, 0xffffffff, 0x00200200, "lo")}},
		{"an up default on lo", []string{ttRow6(ttAny6, 0, ttAny6, 1024, 0x00000001, "lo")}},
		{"default not up", []string{ttRow6(ttAny6, 0, ttRouter6, 1024, 0x00450002, "eth0")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseRoute6(ttRoute6(tc.lines...)); !errors.Is(err, ErrNoDefaultRoute) {
				t.Errorf("parseRoute6 = (%q, %v), want ErrNoDefaultRoute", got, err)
			}
		})
	}
}

func TestParseRoute6SkipsMalformedRows(t *testing.T) {
	got, err := parseRoute6(ttRoute6(
		"00000000000000000000000000000000 00\n",
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 QQQQQQQQ 00000001 00000000 00450003     bad1\n",
		ttRow6(ttAny6, 0, ttRouter6, 100, 0x00450003, "eth0"),
	))
	if err != nil || got != "eth0" {
		t.Errorf("parseRoute6 = (%q, %v), want (\"eth0\", nil) past a truncated row and a bad-metric row", got, err)
	}
}

func TestKernelDefaultRejectsAnythingButAUnicastDefaultRoute(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	lo := slices.IndexFunc(ifaces, func(i net.Interface) bool { return i.Flags&net.FlagLoopback != 0 })
	if lo < 0 {
		t.Skip("no loopback interface")
	}
	loIndex := ifaces[lo].Index
	errNetlink := errors.New("tt: netlink fails")
	for _, tc := range []struct {
		name  string
		route netlink.Route
		err   error
	}{
		{"netlink fails", netlink.Route{}, errNetlink},
		{"a capture route narrower than a default", netlink.Route{Bits: 1, Type: unix.RTN_UNICAST, Index: loIndex}, nil},
		{"an unreachable default", netlink.Route{Type: unix.RTN_UNREACHABLE, Index: loIndex}, nil},
		{"a multipath default naming no interface", netlink.Route{Type: unix.RTN_UNICAST}, nil},
		{"a default out of loopback", netlink.Route{Type: unix.RTN_UNICAST, Index: loIndex}, nil},
		{"a default out of a missing interface", netlink.Route{Type: unix.RTN_UNICAST, Index: 1 << 30}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ttRouteGet(t, func(netip.Addr) (netlink.Route, error) { return tc.route, tc.err })
			if iface, err := kernelDefault(false); err == nil {
				t.Errorf("kernelDefault = %+v, want an error so DefaultInterface reads /proc instead", iface)
			}
		})
	}
}

func TestKernelDefaultAsksForTheFamilysProbe(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	up := slices.IndexFunc(ifaces, func(i net.Interface) bool { return i.Flags&net.FlagLoopback == 0 })
	if up < 0 {
		t.Skip("no interface but loopback")
	}
	for _, ipv6 := range []bool{false, true} {
		var asked netip.Addr
		ttRouteGet(t, func(dst netip.Addr) (netlink.Route, error) {
			asked = dst
			return netlink.Route{Type: unix.RTN_UNICAST, Index: ifaces[up].Index}, nil
		})
		iface, err := kernelDefault(ipv6)
		if err != nil || iface.Index != ifaces[up].Index {
			t.Errorf("kernelDefault(%t) = %+v, %v; want %s", ipv6, iface, err, ifaces[up].Name)
		}
		if asked.Is6() != ipv6 || !asked.IsGlobalUnicast() || asked.IsPrivate() {
			t.Errorf("kernelDefault(%t) asked for %s, want a public address of the family", ipv6, asked)
		}
	}
}

func ttRouteGet(t *testing.T, fn func(netip.Addr) (netlink.Route, error)) {
	t.Helper()
	prev := routeGet
	t.Cleanup(func() { routeGet = prev })
	routeGet = fn
}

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
			if iface, err := DefaultInterface(false); err != nil || iface.Name != want {
				t.Errorf("DefaultInterface(false) %s = %+v, %v; want %s", when, iface, err, want)
			}
		}
		if _, err := DefaultInterface(false); !errors.Is(err, ErrNoDefaultRoute) {
			t.Errorf("DefaultInterface(false) without routes = %v, want ErrNoDefaultRoute", err)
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
