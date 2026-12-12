//go:build !linux

package engine

import "context"

// Clean is CleanElevated: it only checks cfg.
func Clean(ctx context.Context, cfg Config) error {
	return CleanElevated(ctx, cfg)
}

// CleanElevated removes what a TUN of cfg left behind when its process was killed before it could undo it.
// That is nothing here: the system removes the TUN, and its routes with it, once no process holds it, so Clean only checks cfg.
func CleanElevated(_ context.Context, cfg Config) error {
	return Validate(cfg)
}
