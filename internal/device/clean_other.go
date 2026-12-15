//go:build !linux

package device

import (
	"context"

	"github.com/wzshiming/tun/internal/netconf"
)

// Clean only checks cfg: the system removes the TUN, and its routes with it, once no process holds it.
func Clean(_ context.Context, cfg netconf.Config) error {
	return netconf.Validate(cfg)
}
