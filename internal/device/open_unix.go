//go:build darwin || linux

package device

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// OpenLocal creates and configures the TUN in this process, which must be root.
// The device keeps the configuration current as the network changes until it is closed, and then undoes what the TUN would leave behind.
func OpenLocal(ctx context.Context, cfg netconf.Config) (*Device, error) {
	dev, err := createPlatformTUN(createTUNName(cfg), cfg.MTU)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	var iface *net.Interface
	if err == nil {
		iface, err = net.InterfaceByName(name)
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	warnings, err := netconf.Configure(ctx, name, cfg)
	if err != nil {
		dev.Close()
		if uerr := netconf.Unconfigure(cfg, iface.Index); uerr != nil {
			err = errors.Join(err, uerr)
		}
		return nil, err
	}
	// The device keeps what the TUN holds, which release undoes, as Reconfigure changes it.
	var l *live
	stop := netconf.Follow(name, func() bool {
		return slices.ContainsFunc(l.now.Load().Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() })
	})
	release := func() error {
		stop()
		return netconf.Unconfigure(l.now.Load().Config(cfg), iface.Index)
	}
	ld := newLiveDevice(dev, cfg.MTU, release)
	ops := netconf.LocalOps(name, iface.Index, cfg)
	l = newLive(cfg, netconf.HeldOf(cfg, warnings), ld, func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return netconf.Apply(ctx, ops, cfg, now, to)
	})
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: l}, nil
}

// Files returns the queues of the TUN of dev, its File first, which a process with the privileges hands one without them, for FromFiles.
func Files(dev wgtun.Device) []*os.File {
	files := []*os.File{dev.File()}
	for d := dev; d != nil; {
		if q, ok := d.(interface{ Queues() []*os.File }); ok {
			return append(files, q.Queues()...)
		}
		u, ok := d.(interface{ Unwrap() wgtun.Device })
		if !ok {
			break
		}
		d = u.Unwrap()
	}
	return files
}
