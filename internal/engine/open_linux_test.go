package engine

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/netlink"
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
	prevLaunch, prevIsElevated := ttLaunch, hook.IsElevated
	t.Cleanup(func() { ttLaunch, hook.IsElevated = prevLaunch, prevIsElevated })
	hook.IsElevated = launched.Load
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

	cfg := Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Bypass: ttPrefixes("10.0.0.0/8")}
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
