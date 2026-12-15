package engine

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/netflow/defaultroute/netlink"
	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/privileged"
)

// TestCleanRemovesTheRulesAKilledTUNLeft configures veth tt0, standing in for the TUN, in a new network namespace,
// and removes it as the kernel does the TUN of a killed process: Clean leaves its rules while it is up, and removes them once it is gone.
func TestCleanRemovesTheRulesAKilledTUNLeft(t *testing.T) {
	cfg := Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Routes: netset.PrefixesOf(ttPrefixes("0.0.0.0/0")...).Difference(netset.PrefixesOf(ttPrefixes("10.0.0.0/8")...)).Prefixes()}
	err := netlink.InNewNetns(func() {
		if err := netlink.AddVeth("tt0", "tt1"); err != nil {
			t.Errorf("AddVeth: %v", err)
			return
		}
		if _, err := configure(t.Context(), tools{}, "tt0", cfg, defaultRun); err != nil {
			t.Errorf("configure = %v", err)
			return
		}
		if err := CleanElevated(t.Context(), cfg, ttStart); err != nil {
			t.Errorf("Clean beside the TUN still up = %v", err)
		}
		ttCheckRules(t, "cleaned beside the TUN still up", cfg, true, true)

		if err := netlink.DeleteLink("tt0"); err != nil {
			t.Errorf("DeleteLink: %v", err)
			return
		}
		ttCheckRules(t, "the TUN gone with its process", cfg, true, true)
		if err := CleanElevated(t.Context(), cfg, ttStart); err != nil {
			t.Errorf("Clean = %v", err)
		}
		ttCheckRules(t, "cleaned", cfg, false, false)
		if err := CleanElevated(t.Context(), cfg, ttStart); err != nil {
			t.Errorf("Clean again = %v, want nil: nothing left is no failure", err)
		}
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

// TestCleanOfNothingLeftIsNoFailure cleans a configuration of both families that was never applied, in a new network namespace: no rule is there to remove,
// nor, on a kernel without IPv6, any rule of that family to ask for.
func TestCleanOfNothingLeftIsNoFailure(t *testing.T) {
	err := netlink.InNewNetns(func() {
		if err := CleanElevated(t.Context(), ttDefaultConfig(), ttStart); err != nil {
			t.Errorf("Clean of a configuration never applied = %v, want nil", err)
		}
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

func TestCleanLaunchesHelperCommandWithCleanAfterTheSocket(t *testing.T) {
	calls := ttUnixLaunchSwap(t, &elevate.ExitError{Code: 1})
	if err := CleanElevated(t.Context(), ttDefaultConfig(), ttStart); err == nil {
		t.Error("Clean = nil though its helper exited 1 without connecting, want an error")
	}
	if len(*calls) != 1 {
		t.Fatalf("Launch called %d times, want once", len(*calls))
	}
	got := (*calls)[0]
	if len(got) != 4 || got[1] != HelperCommand || !filepath.IsAbs(got[2]) || got[3] != "clean" {
		t.Errorf("Launch got %q, want [<exe> %s <absolute socket> clean]", got, HelperCommand)
	}
}

func TestCleanReturnsErrDeniedWhenThePromptIsDeclined(t *testing.T) {
	ttUnixLaunchSwap(t, elevate.ErrDenied)
	if err := CleanElevated(t.Context(), ttDefaultConfig(), ttStart); err != elevate.ErrDenied {
		t.Errorf("Clean = %v, want elevate.ErrDenied itself", err)
	}
}

// ttCleanHelper makes the process look unprivileged and has ttLaunch run a helper in this process that answers a clean request with what unconfigure returns.
// The helper's peer must be root, as Clean checks, so the test is skipped for any other user.
func ttCleanHelper(t *testing.T, unconfigure func(Config, int) error) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: Clean takes no reply of a helper that is not")
	}
	prevLaunch, prevIsElevated := ttLaunch, privileged.IsElevated
	t.Cleanup(func() { ttLaunch, privileged.IsElevated = prevLaunch, prevIsElevated })
	privileged.IsElevated = func() bool { return false }
	ttLaunch = func(_ context.Context, _ string, args []string) (elevate.Proc, error) {
		proc := &ttRelayProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			conn, err := net.Dial("unix", args[1])
			if err != nil {
				proc.err = err
				return
			}
			defer conn.Close()
			proc.err = ttRelayExit(cleanRequested(conn, unconfigure))
		}()
		return proc, nil
	}
}

func TestCleanAsksTheHelperToUnconfigureTheConfigOfNoInterface(t *testing.T) {
	type call struct {
		cfg   Config
		index int
	}
	var calls []call
	ttCleanHelper(t, func(cfg Config, index int) error {
		calls = append(calls, call{cfg, index})
		return nil
	})
	want := ttDefaultConfig()
	if err := CleanElevated(t.Context(), want, ttStart); err != nil {
		t.Fatalf("Clean through a helper that unconfigured = %v", err)
	}
	if len(calls) != 1 || calls[0].index != 0 || !ttSameConfig(calls[0].cfg, want) {
		t.Errorf("helper unconfigured %+v, want once the config Clean was given, of interface index 0", calls)
	}
}

func ttSameConfig(a, b Config) bool {
	var ab, bb []byte
	ab, _ = frame.Append(ab, a)
	bb, _ = frame.Append(bb, b)
	return string(ab) == string(bb)
}

func TestCleanReturnsWhatTheHelperFailedWith(t *testing.T) {
	ttCleanHelper(t, func(Config, int) error { return errors.New("delete rule: boom") })
	if err := CleanElevated(t.Context(), ttDefaultConfig(), ttStart); err == nil || !strings.Contains(err.Error(), "delete rule: boom") {
		t.Errorf("Clean = %v, want the error its helper failed to unconfigure with", err)
	}
}
