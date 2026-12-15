//go:build darwin || linux || windows

package device

import (
	"context"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// Open opens the TUN in this process, which needs administrator privileges: it returns ErrNotElevated without them.
func Open(ctx context.Context, cfg netconf.Config) (*Device, error) {
	if err := netconf.Validate(cfg); err != nil {
		return nil, err
	}
	if !privileged.IsElevated() {
		return nil, ErrNotElevated
	}
	return OpenLocal(ctx, cfg)
}
