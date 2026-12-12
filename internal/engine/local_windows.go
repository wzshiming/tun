package engine

import (
	"context"

	"github.com/wzshiming/tun/internal/ipconfig"
	"github.com/wzshiming/tun/internal/wintun"
)

// openLocal creates and configures the Wintun adapter in this process, which must be elevated.
func openLocal(ctx context.Context, cfg Config) (*Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dev, err := wintun.New(cfg.name(), cfg.MTU, cfg.RingCapacity)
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
