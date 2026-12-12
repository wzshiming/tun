//go:build windows

package engine

import (
	"context"

	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/privileged"
)

// Open opens the TUN in this process, which needs administrator privileges: it returns ErrNotElevated without them.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if !hook.IsElevated() {
		return nil, ErrNotElevated
	}
	return openLocal(ctx, cfg)
}

// OpenElevated is Open that has the TUN opened by a helper launched with start, prompting for administrator privileges through UAC, unless the process is elevated.
// The helper relays the packets of the TUN it holds until the Device is closed.
func OpenElevated(ctx context.Context, cfg Config, start privileged.Start) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if hook.IsElevated() {
		return openLocal(ctx, cfg)
	}
	return openViaRelay(ctx, cfg, start)
}
