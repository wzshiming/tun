package engine

import (
	"context"

	"github.com/wzshiming/tun/internal/guid"
	"github.com/wzshiming/tun/internal/ipconfig"
	"github.com/wzshiming/tun/internal/wintun"
)

// openLocal creates and configures the Wintun adapter in this process, which must be elevated.
func openLocal(ctx context.Context, cfg Config) (*Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Validate checked the GUID; an empty one leaves id all zeros, which takes the GUID of the name.
	var id [16]byte
	if cfg.Windows.GUID != "" {
		id, _ = guid.Parse(cfg.Windows.GUID)
	}
	dev, err := wintun.New(cfg.name(), cfg.MTU, cfg.Windows.RingCapacity, id)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	var warnings []string
	if err == nil {
		warnings, err = configureVia(ctx, cfg, ipconfig.LUID(dev.LUID()))
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	ld := newLiveDevice(dev, cfg.MTU, nil)
	ops := viaOps(ipconfig.LUID(dev.LUID()))
	l := newLive(cfg, heldOf(cfg, warnings), ld, func(ctx context.Context, now held, to Config) (*held, []string, error) {
		return applyLocal(ctx, ops, cfg, now, to)
	})
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: l}, nil
}
