//go:build !darwin && !linux && !windows

package tunhelper

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// Open returns device.ErrUnsupported: TUN devices need macOS, Linux or Windows.
func Open(ctx context.Context, cfg netconf.Config, _ privileged.Start) (*device.Device, error) {
	return nil, device.ErrUnsupported
}

// HelperUsage is how the helper is run.
const HelperUsage = "usage: tun-helper <where to connect>"

// Helper reports that tun-helper is unsupported here and returns 2.
func Helper(ctx context.Context, args []string, dial privileged.Dial) int {
	fmt.Fprintf(os.Stderr, "tun-helper: unsupported on %s\n", runtime.GOOS)
	return 2
}
