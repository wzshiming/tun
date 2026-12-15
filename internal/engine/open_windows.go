//go:build windows

package engine

import (
	"context"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// openByHelper is OpenElevated of a process that is not elevated: the helper, launched through UAC, relays the packets of the TUN it holds until the Device is closed.
func openByHelper(ctx context.Context, cfg netconf.Config, start privileged.Start) (*Device, error) {
	return openViaRelay(ctx, cfg, start)
}
