package device

import (
	"context"
	"fmt"
	"slices"

	"github.com/wzshiming/tun/internal/guid"
	"github.com/wzshiming/tun/internal/ipconfig"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/wintun"
)

// OpenLocal creates and configures the Wintun adapter in this process, which must be elevated.
func OpenLocal(ctx context.Context, cfg netconf.Config) (*Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Validate checked the GUID; an empty one leaves id all zeros, which takes the GUID of the name.
	var id [16]byte
	if cfg.Windows.GUID != "" {
		id, _ = guid.Parse(cfg.Windows.GUID)
	}
	dev, err := wintun.New(cfg.IfName(), cfg.MTU, cfg.Windows.RingCapacity, id)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	var warnings []string
	if err == nil {
		warnings, err = netconf.ConfigureVia(ctx, cfg, ipconfig.LUID(dev.LUID()))
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	// The rule only matters to the mixed and system stacks, so failing to add it only warns.
	if err := netconf.AllowPeers(name, netconf.HeldOf(cfg, warnings).Addresses); err != nil {
		warnings = append(warnings, fmt.Sprintf("firewall: %v", err))
	}
	ld := newLiveDevice(dev, cfg.MTU, func() error {
		netconf.RemovePeers(name)
		return nil
	})
	ops := netconf.ViaOps(ipconfig.LUID(dev.LUID()))
	ops.After = func(_ context.Context, from, to netconf.Config) string {
		if slices.Equal(from.Addresses, to.Addresses) {
			return ""
		}
		if err := netconf.AllowPeers(name, to.Addresses); err != nil {
			return fmt.Sprintf("firewall: %v", err)
		}
		return ""
	}
	l := newLive(cfg, netconf.HeldOf(cfg, warnings), ld, func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return netconf.Apply(ctx, ops, cfg, now, to)
	})
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: l}, nil
}
