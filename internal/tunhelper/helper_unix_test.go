//go:build darwin || linux

package tunhelper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
)

// ttSystemGuard stands in for the seams that open a TUN or undo a configuration, so no test can reach the host network.
type ttSystemGuard struct {
	mu    sync.Mutex
	calls []string
}

func ttGuardSystem(t *testing.T) *ttSystemGuard {
	t.Helper()
	g := &ttSystemGuard{}
	prevOpen, prevUnconfigure := openLocal, unconfigure
	t.Cleanup(func() { openLocal, unconfigure = prevOpen, prevUnconfigure })
	openLocal = func(_ context.Context, cfg netconf.Config) (*device.Device, error) {
		g.record(fmt.Sprintf("openLocal(%+v)", cfg))
		return nil, errors.New("tt: opening a TUN is disabled in tests")
	}
	unconfigure = func(cfg netconf.Config, index int) error {
		g.record(fmt.Sprintf("unconfigure(%+v, %d)", cfg, index))
		return errors.New("tt: unconfiguring is disabled in tests")
	}
	return g
}

func (g *ttSystemGuard) record(call string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls = append(g.calls, call)
}

func (g *ttSystemGuard) touched() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.calls)
}

const ttNameFile = "/nonexistent/tt-wg-tun-name"

// ttHelperRefuses checks Helper fails without creating a device, running a command or unsetting WG_TUN_NAME_FILE:
// with 2 for its usage, or with 1 for arguments that begin with where to connect but name nothing to connect to.
func ttHelperRefuses(t *testing.T, args []string) {
	t.Helper()
	guard := ttGuardSystem(t)
	t.Setenv("WG_TUN_NAME_FILE", ttNameFile)
	if got := ttHelper(args); got != 2 && got != 1 {
		t.Errorf("Helper(%q) = %d, want 2 or 1", args, got)
	}
	if calls := guard.touched(); len(calls) != 0 {
		t.Errorf("Helper(%q) reached the system: %q", args, calls)
	}
	if v, ok := os.LookupEnv("WG_TUN_NAME_FILE"); !ok || v != ttNameFile {
		t.Errorf("Helper(%q) left WG_TUN_NAME_FILE = %q (set: %t), want it untouched", args, v, ok)
	}
}

func TestHelperRejectsUsage(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no argument", nil},
		{"relative path", []string{"rel"}},
		{"two paths", []string{"/a", "/b"}},
		{"clean before the path", []string{"clean", "/a"}},
		{"an argument after clean", []string{"/a", "clean", "clean"}},
	} {
		t.Run(tc.name, func(t *testing.T) { ttHelperRefuses(t, tc.args) })
	}
}

func TestHelperRefusesNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a non-root user")
	}
	ttHelperRefuses(t, []string{"/nonexistent/s"})
}
