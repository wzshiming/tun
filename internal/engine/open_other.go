//go:build !darwin && !linux && !windows

package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"

	"github.com/wzshiming/tun/internal/privileged"
)

// Open returns ErrUnsupported: TUN devices need macOS, Linux or Windows.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	return nil, ErrUnsupported
}

// OpenElevated returns ErrUnsupported: TUN devices need macOS, Linux or Windows.
func OpenElevated(ctx context.Context, cfg Config, _ privileged.Start) (*Device, error) {
	return nil, ErrUnsupported
}

// HelperUsage is how the helper is run.
const HelperUsage = "usage: tun-helper <where to connect>"

// Helper reports that tun-helper is unsupported here and returns 2.
func Helper(conn net.Conn, args []string) int {
	conn.Close()
	fmt.Fprintf(os.Stderr, "tun-helper: unsupported on %s\n", runtime.GOOS)
	return 2
}
