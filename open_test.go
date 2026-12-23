//go:build darwin || linux || windows

package tun

import (
	"testing"

	"github.com/wzshiming/tun/internal/privileged"
)

func TestOpenAndCleanWithoutPrivilegesReturnErrNotElevated(t *testing.T) {
	prev := privileged.IsElevated
	t.Cleanup(func() { privileged.IsElevated = prev })
	privileged.IsElevated = func() bool { return false }
	if dev, err := Open(t.Context(), DefaultConfig()); err != ErrNotElevated {
		if dev != nil {
			dev.Close()
		}
		t.Errorf("Open without privileges = %v, want ErrNotElevated", err)
	}
	if err := Clean(t.Context(), DefaultConfig()); err != nil && err != ErrNotElevated {
		t.Errorf("Clean without privileges = %v, want ErrNotElevated, or nil where it has nothing to remove", err)
	}
	if _, err := Open(t.Context(), Config{}); err == nil || err == ErrNotElevated {
		t.Errorf("Open of an empty config = %v, want what Validate refuses first", err)
	}
}
