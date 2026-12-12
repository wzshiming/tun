//go:build windows

package engine

import (
	"errors"
	"fmt"
	"os"

	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/privileged"
)

// HelperUsage is how the helper is run, where to connect being the Args of a connect.Listener of github.com/wzshiming/elevate/connect.
const HelperUsage = "usage: tun-helper <where to connect>"

// Helper runs the helper that OpenElevated launches elevated, with args, its arguments past HelperCommand, which it connects back with dial, and returns its exit code.
// Unless it runs elevated it fails before connecting.
func Helper(args []string, dial privileged.Dial) int {
	if !hook.IsElevated() {
		fmt.Fprintln(os.Stderr, "tun-helper: must run elevated")
		return 2
	}
	conn, args, err := dial(args)
	if errors.Is(err, privileged.ErrUsage) {
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		return 1
	}
	if len(args) != 0 {
		conn.Close()
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	return serveHelper(conn, openLocal)
}
