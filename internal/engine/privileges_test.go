//go:build darwin || linux || windows

package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

func TestOpenAndCleanWithoutPrivilegesReturnErrNotElevatedWithoutPrompting(t *testing.T) {
	prevLaunch, prevIsElevated := ttLaunch, privileged.IsElevated
	t.Cleanup(func() { ttLaunch, privileged.IsElevated = prevLaunch, prevIsElevated })
	privileged.IsElevated = func() bool { return false }
	ttLaunch = func(context.Context, string, []string) (elevate.Proc, error) {
		t.Error("prompted for administrator privileges")
		return nil, errors.New("no prompt")
	}
	if dev, err := Open(t.Context(), ttDefaultConfig()); err != ErrNotElevated {
		if dev != nil {
			dev.Close()
		}
		t.Errorf("Open without privileges = %v, want ErrNotElevated", err)
	}
	if err := Clean(t.Context(), ttDefaultConfig()); err != nil && err != ErrNotElevated {
		t.Errorf("Clean without privileges = %v, want ErrNotElevated, or nil where it has nothing to remove", err)
	}
	if _, err := Open(t.Context(), netconf.Config{}); err == nil || err == ErrNotElevated {
		t.Errorf("Open of an empty config = %v, want what Validate refuses first", err)
	}
}
