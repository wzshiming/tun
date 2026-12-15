//go:build darwin || linux || windows

package tunhelper

import (
	"context"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// openLocal opens the TUN in a process with administrator privileges, the helper's; tests replace it.
var openLocal = device.OpenLocal

// Open is device.Open that has the TUN opened by a helper launched with start, prompting for administrator privileges, unless the process has them already; see openByHelper.
func Open(ctx context.Context, cfg netconf.Config, start privileged.Start) (*device.Device, error) {
	if err := netconf.Validate(cfg); err != nil {
		return nil, err
	}
	if privileged.IsElevated() {
		return openLocal(ctx, cfg)
	}
	return openByHelper(ctx, cfg, start)
}
