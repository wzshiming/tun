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
	if cfg.GUID != "" {
		id, _ = guid.Parse(cfg.GUID)
	}
	dev, err := wintun.New(cfg.name(), cfg.MTU, cfg.RingCapacity, id)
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
	return &Device{Device: dev, Interface: name, Warnings: warnings}, nil
}
