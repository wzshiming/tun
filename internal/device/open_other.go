//go:build !darwin && !linux && !windows

package device

import (
	"context"

	"github.com/wzshiming/tun/internal/netconf"
)

// Open returns ErrUnsupported: TUN devices need macOS, Linux or Windows.
func Open(ctx context.Context, cfg netconf.Config) (*Device, error) {
	return nil, ErrUnsupported
}
