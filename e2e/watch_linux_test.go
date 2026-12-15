package e2e

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/defaultroute/netlink"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/internal/privileged"
)

// watchChildEnv marks the copy of the test binary that TestE2ERootBypassWatchFollowsDefaultRouteChange runs in a new network namespace.
const watchChildEnv = "TUN_E2E_WATCH_CHILD"

// TestE2ERootBypassWatchFollowsDefaultRouteChange moves the IPv4 default route from main0 to policy0, by a rule as wg-quick adds one,
// and checks that Watch reports the switch and that a dialer which bound to main0 before binds the next socket to policy0 at once.
// The package watches route events in the namespace it first starts in, so the test runs in a copy of the binary placed wholly in a new namespace.
func TestE2ERootBypassWatchFollowsDefaultRouteChange(t *testing.T) {
	if os.Getenv(watchChildEnv) == "1" {
		watchChild(t)
		return
	}
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestE2ERootBypassWatchFollowsDefaultRouteChange$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), watchChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("child:\n%s", out)
	if err != nil {
		t.Fatalf("child in a new network namespace: %v", err)
	}
}

func watchChild(t *testing.T) {
	index := map[string]int{}
	for i, pair := range [][2]string{{"main0", "main1"}, {"policy0", "policy1"}} {
		if err := netlink.AddVeth(pair[0], pair[1]); err != nil {
			t.Fatalf("AddVeth(%s, %s): %v", pair[0], pair[1], err)
		}
		for j, name := range pair {
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatalf("InterfaceByName(%s): %v", name, err)
			}
			addr := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 99, byte(i), byte(j + 1)}), 24)
			if err := netlink.AddAddress(iface.Index, addr); err != nil {
				t.Fatalf("AddAddress(%s, %s): %v", name, addr, err)
			}
			if err := netlink.SetUp(iface.Index); err != nil {
				t.Fatalf("SetUp(%s): %v", name, err)
			}
			index[name] = iface.Index
		}
	}
	def := netip.MustParsePrefix("0.0.0.0/0")
	if err := netlink.AddRoute(index["main0"], def, unix.RT_TABLE_MAIN); err != nil {
		t.Fatalf("AddRoute(%s, main0): %v", def, err)
	}

	changes, err := defaultroute.Watch(t.Context())
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	dialer := bypass.NewDialer(func() netset.Prefixes { return netset.PrefixesOf(netip.MustParsePrefix("198.18.0.0/15")) })
	dial := func() string {
		t.Helper()
		conn, err := dialer.DialContext(t.Context(), "udp4", "198.18.0.1:9")
		if err != nil {
			t.Fatalf("DialContext(udp4, 198.18.0.1:9): %v", err)
		}
		defer conn.Close()
		return bypassFixBoundDevice(t, conn)
	}
	if device := dial(); device != "main0" {
		t.Fatalf("dial before the change bound to %q, want main0", device)
	}

	start := time.Now()
	if err := netlink.AddRoute(index["policy0"], def, 51820); err != nil {
		t.Fatalf("AddRoute(%s, policy0, table 51820): %v", def, err)
	}
	if err := netlink.AddRule(netlink.Rule{Table: 51820, Priority: 100, SuppressPrefixlen: -1}); err != nil {
		t.Fatalf("AddRule(table 51820): %v", err)
	}
	for {
		select {
		case c, ok := <-changes:
			if !ok {
				t.Fatal("Watch closed its channel")
			}
			t.Logf("%s after %s", c, time.Since(start).Round(time.Millisecond))
			if c.Network != "ip4" {
				continue
			}
			if c.Old == nil || c.Old.Name != "main0" || c.New == nil || c.New.Name != "policy0" {
				t.Fatalf("change = %s, want IPv4 main0 -> policy0", c)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Watch reported no change within 10s")
		}
		break
	}
	// The dialer's lookup is kept for a minute while route changes are watched; only the event makes it look again now.
	if device := dial(); device != "policy0" {
		t.Errorf("dial after the change bound to %q, want policy0", device)
	}
}
