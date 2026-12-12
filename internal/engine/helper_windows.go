//go:build windows

package engine

import (
	"fmt"
	"net"
	"os"

	"github.com/wzshiming/tun/internal/hook"
)

// HelperUsage is how the helper is run, where to connect being the Args of a connect.Listener of github.com/wzshiming/elevate/connect.
const HelperUsage = "usage: tun-helper <where to connect>"

// Helper runs the helper that OpenElevated launches elevated, connected back over conn, with args, its arguments past where to connect, and returns its exit code.
func Helper(conn net.Conn, args []string) int {
	if len(args) != 0 {
		conn.Close()
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	if !hook.IsElevated() {
		conn.Close()
		fmt.Fprintln(os.Stderr, "tun-helper: must run elevated")
		return 2
	}
	return serveHelper(conn, openLocal)
}
