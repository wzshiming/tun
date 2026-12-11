//go:build darwin

package routesock

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestIsRouteChange(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
		want bool
	}{
		{"add", []byte{92, 0, unix.RTM_VERSION, unix.RTM_ADD}, true},
		{"delete", []byte{92, 0, unix.RTM_VERSION, unix.RTM_DELETE}, true},
		{"change", []byte{92, 0, unix.RTM_VERSION, unix.RTM_CHANGE}, true},
		{"ifinfo", []byte{112, 0, unix.RTM_VERSION, unix.RTM_IFINFO}, true},
		{"newaddr", []byte{20, 0, unix.RTM_VERSION, unix.RTM_NEWADDR}, true},
		{"get", []byte{92, 0, unix.RTM_VERSION, unix.RTM_GET}, false},
		{"miss", []byte{92, 0, unix.RTM_VERSION, unix.RTM_MISS}, false},
		{"other version", []byte{92, 0, unix.RTM_VERSION + 1, unix.RTM_ADD}, false},
		{"short", []byte{92, 0, unix.RTM_VERSION}, false},
	} {
		if got := isRouteChange(tc.msg); got != tc.want {
			t.Errorf("%s: isRouteChange(%v) = %t, want %t", tc.name, tc.msg, got, tc.want)
		}
	}
}
