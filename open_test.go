//go:build darwin || linux || windows

package tun

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/privileged/launch"
)

// ttUnprivileged makes the process look unprivileged and fails t on any prompt for the privileges until t ends.
func ttUnprivileged(t *testing.T) {
	t.Helper()
	prevLaunch, prevIsElevated := launch.Launch, privileged.IsElevated
	t.Cleanup(func() { launch.Launch, privileged.IsElevated = prevLaunch, prevIsElevated })
	privileged.IsElevated = func() bool { return false }
	launch.Launch = func(context.Context, string, []string) (elevate.Proc, error) {
		t.Error("prompted for administrator privileges")
		return nil, errors.New("no prompt")
	}
}

func TestOpenAndCleanWithoutPrivilegesReturnErrNotElevatedWithoutPrompting(t *testing.T) {
	ttUnprivileged(t)
	if dev, err := Open(t.Context(), DefaultConfig()); err != ErrNotElevated {
		if dev != nil {
			dev.Close()
		}
		t.Errorf("Open without privileges = %v, want ErrNotElevated", err)
	}
	if err := Clean(t.Context(), DefaultConfig()); err != nil && err != ErrNotElevated {
		t.Errorf("Clean without privileges = %v, want ErrNotElevated, or nil where it has nothing to remove", err)
	}
}

// Package elevated opens and cleans with a ctx that carries how to launch the helper.
func TestOpenAndCleanWithAStartLaunchTheHelper(t *testing.T) {
	ttUnprivileged(t)
	launched := errors.New("tt: launched")
	var calls [][]string
	ctx := privileged.WithStart(t.Context(), func(_ context.Context, args []string) (privileged.Helper, error) {
		calls = append(calls, args)
		return nil, launched
	})
	if _, err := Open(ctx, DefaultConfig()); err != launched {
		t.Errorf("Open = %v, want the error of the launch", err)
	}
	err := Clean(ctx, DefaultConfig())
	want := [][]string{nil}
	if runtime.GOOS == "linux" {
		want = append(want, []string{"clean"})
		if err != launched {
			t.Errorf("Clean = %v, want the error of the launch", err)
		}
	} else if err != nil {
		t.Errorf("Clean = %v, want nil: there is nothing to remove", err)
	}
	if !slices.EqualFunc(calls, want, slices.Equal) {
		t.Errorf("launched with %q, want %q", calls, want)
	}
	if _, err := Open(ctx, Config{}); err == nil || err == launched {
		t.Errorf("Open of an empty config = %v, want what Validate refuses before any launch", err)
	}
}
