//go:build darwin || linux

package tunhelper

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// ttUnixLaunchSwap makes the process look unprivileged and routes ttLaunch to a helper that exits at once with waitErr; it returns the recorded launches.
func ttUnixLaunchSwap(t *testing.T, waitErr error) *[][]string {
	t.Helper()
	prevLaunch, prevIsElevated := ttLaunch, privileged.IsElevated
	t.Cleanup(func() { ttLaunch, privileged.IsElevated = prevLaunch, prevIsElevated })
	var calls [][]string
	privileged.IsElevated = func() bool { return false }
	ttLaunch = func(_ context.Context, exe string, args []string) (elevate.Proc, error) {
		calls = append(calls, append([]string{exe}, args...))
		proc := &ttProc{done: make(chan struct{}), err: waitErr}
		close(proc.done)
		return proc, nil
	}
	return &calls
}

func TestOpenLaunchesHelperCommandOnTheSocket(t *testing.T) {
	calls := ttUnixLaunchSwap(t, &elevate.ExitError{Code: 1})
	Open(t.Context(), ttDefaultConfig(), ttStart)
	if len(*calls) != 1 {
		t.Fatalf("Launch called %d times, want once", len(*calls))
	}
	got := (*calls)[0]
	if len(got) != 3 || got[1] != HelperCommand || !filepath.IsAbs(got[2]) {
		t.Errorf("Launch got %q, want [<exe> %s <absolute socket>]", got, HelperCommand)
	}
}

func TestOpenReturnsErrDeniedWhenThePromptIsDeclined(t *testing.T) {
	ttUnixLaunchSwap(t, elevate.ErrDenied)
	if _, err := Open(t.Context(), ttDefaultConfig(), ttStart); err != elevate.ErrDenied {
		t.Errorf("Open = %v, want elevate.ErrDenied itself", err)
	}
}

func TestOpenReportsHelperExitCodeAndStderr(t *testing.T) {
	ttUnixLaunchSwap(t, &elevate.ExitError{Code: 7, Stderr: "boom"})
	_, err := Open(t.Context(), ttDefaultConfig(), ttStart)
	if _, ok := errors.AsType[*elevate.ExitError](err); !ok || !strings.Contains(err.Error(), "7") || !strings.Contains(err.Error(), "boom") {
		t.Errorf("Open = %v, want an *elevate.ExitError naming exit code 7 and stderr boom", err)
	}
	if err != nil && strings.Contains(err.Error(), "tun helper: elevate:") {
		t.Errorf("Open = %q, want a single prefix before elevate's", err)
	}
}

func TestOpenReturnsTheLaunchError(t *testing.T) {
	ttUnixLaunchSwap(t, nil)
	launchErr := errors.New("no launcher")
	ttLaunch = func(context.Context, string, []string) (elevate.Proc, error) { return nil, launchErr }
	if _, err := Open(t.Context(), ttDefaultConfig(), ttStart); !errors.Is(err, launchErr) {
		t.Errorf("Open = %v, want the launch error", err)
	}
}

func TestOpenFailsWhenTheHelperExitsCleanlyWithoutConnecting(t *testing.T) {
	ttUnixLaunchSwap(t, nil)
	dev, err := Open(t.Context(), ttDefaultConfig(), ttStart)
	if err == nil {
		dev.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "exited before connecting") {
		t.Errorf("Open = %v after the helper exited 0 without connecting, want an error saying it exited before connecting", err)
	}
}

func TestHelperReconfigureHasTheHelperReconfigureItsTUN(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	o := &ttLiveOps{fail: map[string]bool{}}
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	helper := ttLiveDevice(ttNopDev{}, cfg, nil, o)
	code := make(chan int, 1)
	go func() { code <- serveReconfigure(t.Context(), b, helper) }()

	hc := &helperControl{conn: a}
	h, _, err := hc.reconfigure(t.Context(), netconf.Held{}, ttLiveConfig("10.0.0.1/24", "9.0.0.0/8"))
	if err != nil || h == nil || !slices.Equal(h.Installed, ttPrefixes("9.0.0.0/8")) {
		t.Errorf("reconfigure = %+v, %v, want [9.0.0.0/8] installed", h, err)
	}
	o.fail["route add 7.0.0.0/8"] = true
	h, _, err = hc.reconfigure(t.Context(), netconf.Held{}, ttLiveConfig("10.0.0.1/24", "7.0.0.0/8"))
	if err == nil || h == nil || !slices.Equal(h.Installed, ttPrefixes("9.0.0.0/8")) {
		t.Errorf("reconfigure = %+v, %v, want [9.0.0.0/8] installed and the failure", h, err)
	}
	a.Close()
	if c := <-code; c != 0 {
		t.Errorf("serveReconfigure = %d once the parent closed, want 0", c)
	}
}

func TestServeReconfigureExitsZeroOnceItsContextEnds(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	ctx, cancel := context.WithCancel(t.Context())
	// As Helper does: the end of ctx closes the conn, which the read waits on.
	defer context.AfterFunc(ctx, func() { b.Close() })()
	code := make(chan int, 1)
	go func() { code <- serveReconfigure(ctx, b, nil) }()
	cancel()
	select {
	case c := <-code:
		if c != 0 {
			t.Errorf("serveReconfigure = %d once its ctx ended, want 0", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveReconfigure did not return once its ctx ended")
	}
}

func TestHelperReconfigureEndsWithItsContext(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go io.Copy(io.Discard, b) // a helper that never answers
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	hc := &helperControl{conn: a}
	if h, _, err := hc.reconfigure(ctx, netconf.Held{}, netconf.Config{MTU: 1500}); !errors.Is(err, context.DeadlineExceeded) || h != nil {
		t.Errorf("reconfigure = %v, %v, want the context's deadline and the TUN unknown", h, err)
	}
	// A late reply would answer the next request: the helper is lost for reconfiguring.
	if _, _, err := hc.reconfigure(t.Context(), netconf.Held{}, netconf.Config{MTU: 1500}); err == nil || !strings.Contains(err.Error(), "lost") {
		t.Errorf("reconfigure after a failed one = %v, want the helper lost", err)
	}
}

// ttNopDev is a wgtun.Device that only has no events and closes.
type ttNopDev struct{ wgtun.Device }

func (ttNopDev) Events() <-chan wgtun.Event { return nil }
func (ttNopDev) Close() error               { return nil }

func ttLiveConfig(addrs, routes string) netconf.Config {
	return netconf.Config{Addresses: ttPrefixes(strings.Fields(addrs)...), MTU: 1500, Routes: ttPrefixes(strings.Fields(routes)...)}
}
