package device

import (
	"context"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// Clean removes what a TUN of cfg left behind when its process was killed before it could undo it, which needs administrator privileges: it returns ErrNotElevated without them.
// That is the policy rules of cfg that no TUN uses any more; the TUN itself and its routes went with the process.
func Clean(ctx context.Context, cfg netconf.Config) error {
	if err := netconf.Validate(cfg); err != nil {
		return err
	}
	if !privileged.IsElevated() {
		return ErrNotElevated
	}
	return netconf.Unconfigure(cfg, 0)
}
