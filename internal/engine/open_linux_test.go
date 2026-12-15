package engine

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/netflow/defaultroute/netlink"
	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// helperChildEnv marks the copy of the test binary that TestOpenHelperStaysUntilClose runs in a new network namespace.
const helperChildEnv = "TUN_TEST_HELPER_CHILD"

// TestOpenHelperStaysUntilClose opens a TUN as an unprivileged process does, through a helper run here in place of the elevated one,
// and checks that the helper stays while the TUN is open and that closing it ends the helper, which removes the interface and its rules.
// The TUN, its routes and rules live in a copy of the test binary placed in a new network namespace.
func TestOpenHelperStaysUntilClose(t *testing.T) {
	if os.Getenv(helperChildEnv) == "1" {
		helperChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenHelperStaysUntilClose$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), helperChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	if err != nil && os.Geteuid() != 0 {
		t.Skipf("needs root for a network namespace and a TUN: %v", err)
	}
	t.Logf("child:\n%s", out)
	if err != nil {
		t.Fatalf("child in a new network namespace: %v", err)
	}
}

func helperChild(t *testing.T) {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("no TUN: %v", err)
	}
	// Open runs unprivileged until it launches the helper, which runs as root.
	var launched atomic.Bool
	exited := make(chan int, 1)
	prevLaunch, prevIsElevated := ttLaunch, privileged.IsElevated
	t.Cleanup(func() { ttLaunch, privileged.IsElevated = prevLaunch, prevIsElevated })
	privileged.IsElevated = launched.Load
	ttLaunch = func(_ context.Context, _ string, args []string) (elevate.Proc, error) {
		launched.Store(true)
		proc := &ttRelayProc{done: make(chan struct{})}
		go func() {
			code := ttHelper(args[1:])
			proc.err = ttRelayExit(code)
			exited <- code
			close(proc.done)
		}()
		return proc, nil
	}

	cfg := netconf.Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Routes: netset.PrefixesOf(ttPrefixes("0.0.0.0/0")...).Difference(netset.PrefixesOf(ttPrefixes("10.0.0.0/8")...)).Prefixes()}
	dev, err := OpenElevated(t.Context(), cfg, ttStart)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := net.InterfaceByName(dev.Interface); err != nil {
		t.Fatalf("InterfaceByName(%s): %v", dev.Interface, err)
	}
	ttCheckRules(t, "open", cfg, true, true)
	select {
	case code := <-exited:
		t.Fatalf("helper exited with %d while the TUN is open, want it to stay", code)
	case <-time.After(200 * time.Millisecond):
	}

	// The helper reconfigures the TUN it holds: 8.8.8.8 leaves it, 10.1.1.1 comes in, and its address and MTU change.
	iface, _ := net.InterfaceByName(dev.Interface)
	via := func(addr string) bool {
		r, err := netlink.RouteGet(netip.MustParseAddr(addr))
		return err == nil && r.Index == iface.Index
	}
	if !via("8.8.8.8") || via("10.1.1.1") {
		t.Fatalf("before Reconfigure: 8.8.8.8 via the TUN %v, 10.1.1.1 %v; want true, false", via("8.8.8.8"), via("10.1.1.1"))
	}
	to := netconf.Config{Addresses: ttPrefixes("198.18.0.5/30"), MTU: 1400, Routes: ttPrefixes("10.1.0.0/16")}
	if w, err := dev.Reconfigure(t.Context(), to); err != nil || len(w) != 0 {
		t.Fatalf("Reconfigure = %q, %v", w, err)
	}
	if via("8.8.8.8") || !via("10.1.1.1") {
		t.Errorf("after Reconfigure: 8.8.8.8 via the TUN %v, 10.1.1.1 %v; want false, true", via("8.8.8.8"), via("10.1.1.1"))
	}
	if got, want := dev.Routes().Prefixes(), ttPrefixes("10.1.0.0/16"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
	iface, _ = net.InterfaceByName(dev.Interface)
	addrs, _ := iface.Addrs()
	if iface.MTU != 1400 || len(addrs) != 1 || addrs[0].String() != "198.18.0.5/30" {
		t.Errorf("after Reconfigure: MTU %d, addresses %v; want 1400, [198.18.0.5/30]", iface.MTU, addrs)
	}
	if mtu, _ := dev.MTU(); mtu != 1400 {
		t.Errorf("device MTU = %d, want 1400", mtu)
	}
	ttCheckRules(t, "reconfigured", to, true, true)
	// The rule from the old address went with it.
	old := cfg
	old.Routes = nil
	_, own, err := netconf.RulesOf(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range own {
		if ttRulePresent(t, r) {
			t.Errorf("rule %+v of the old address still there", r)
		}
	}
	cfg = to

	if err := dev.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case code := <-exited:
		if code != 0 {
			t.Errorf("helper exited with %d after Close, want 0", code)
		}
	default:
		t.Fatal("Close returned before the helper exited")
	}
	if _, err := net.InterfaceByName(dev.Interface); err == nil {
		t.Errorf("%s still there after Close", dev.Interface)
	}
	if r, err := netlink.RouteGet(netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Errorf("RouteGet(1.1.1.1) = %+v after Close, want no route", r)
	}
	ttCheckRules(t, "closed", cfg, false, false)
}
