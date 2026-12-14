package engine

import (
	"context"
	"fmt"
	"slices"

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
	// The rule only matters to the mixed stack, so failing to add it only warns.
	if err := allowPeers(name, heldOf(cfg, warnings).Addresses); err != nil {
		warnings = append(warnings, fmt.Sprintf("firewall: %v", err))
	}
	ld := newLiveDevice(dev, cfg.MTU, func() error {
		removePeers(name)
		return nil
	})
	ops := viaOps(ipconfig.LUID(dev.LUID()))
	ops.after = func(_ context.Context, from, to Config) string {
		if slices.Equal(from.Addresses, to.Addresses) {
			return ""
		}
		if err := allowPeers(name, to.Addresses); err != nil {
			return fmt.Sprintf("firewall: %v", err)
		}
		return ""
	}
	l := newLive(cfg, heldOf(cfg, warnings), ld, func(ctx context.Context, now held, to Config) (*held, []string, error) {
		return applyLocal(ctx, ops, cfg, now, to)
	})
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: l}, nil
}
