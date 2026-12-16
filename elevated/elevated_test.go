package elevated

import (
	"testing"

	"github.com/wzshiming/elevate"
)

func TestCommandIsTunHelper(t *testing.T) {
	if Command != "tun-helper" {
		t.Errorf("Command = %q, want tun-helper", Command)
	}
}

func TestErrDeniedIsElevateErrDenied(t *testing.T) {
	if ErrDenied != elevate.ErrDenied {
		t.Errorf("ErrDenied = %v, want elevate.ErrDenied", ErrDenied)
	}
}

func TestHelperRefusesArgumentsThatAreNotWhereToConnect(t *testing.T) {
	for _, args := range [][]string{nil, {"rel"}, {"clean", "/a"}} {
		if got := Helper(t.Context(), args); got != 2 {
			t.Errorf("Helper(%q) = %d, want 2", args, got)
		}
	}
}
