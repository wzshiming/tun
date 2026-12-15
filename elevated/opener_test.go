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

func TestOpenerLaunchesTheHelperWithItsLaunch(t *testing.T) {
	prev := privileged.IsElevated
	t.Cleanup(func() { privileged.IsElevated = prev })
	privileged.IsElevated = func() bool { return false }
	launched := errors.New("tt: launched")
	var calls [][]string
	o := Opener{Launch: func(_ context.Context, exe string, args []string) (elevate.Proc, error) {
		if exe == "" {
			t.Error("Launch got no executable")
		}
		calls = append(calls, args)
		return nil, launched
	}}
	if dev, err := o.Open(t.Context(), tun.DefaultConfig()); err == nil {
		dev.Close()
		t.Fatal("Open succeeded though Launch failed")
	} else if !errors.Is(err, launched) {
		t.Errorf("Open = %v, want the error of Launch", err)
	}
	if len(calls) == 0 || len(calls[0]) == 0 || calls[0][0] != Command {
		t.Errorf("Launch got %q, want the helper's arguments, beginning with %s", calls, Command)
	}
}
