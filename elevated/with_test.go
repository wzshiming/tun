//go:build darwin || linux || windows

package elevated

import (
	"context"
	"errors"
	"testing"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/internal/privileged"
)

func TestOpenWithLaunchesTheHelperWithItsLauncher(t *testing.T) {
	prev := privileged.IsElevated
	t.Cleanup(func() { privileged.IsElevated = prev })
	privileged.IsElevated = func() bool { return false }
	launched := errors.New("tt: launched")
	var calls [][]string
	launcher := func(_ context.Context, exe string, args []string) (elevate.Proc, error) {
		if exe == "" {
			t.Error("the launcher got no executable")
		}
		calls = append(calls, args)
		return nil, launched
	}
	if dev, err := OpenWith(t.Context(), launcher, tun.DefaultConfig()); err == nil {
		dev.Close()
		t.Fatal("OpenWith succeeded though the launcher failed")
	} else if !errors.Is(err, launched) {
		t.Errorf("OpenWith = %v, want the error of the launcher", err)
	}
	if len(calls) == 0 || len(calls[0]) == 0 || calls[0][0] != Command {
		t.Errorf("the launcher got %q, want the helper's arguments, beginning with %s", calls, Command)
	}
}
