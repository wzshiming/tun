package tunhelper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
)

// ttLiveOps records the steps applyLocal takes, failing those of fail.
type ttLiveOps struct {
	ops  []string
	fail map[string]bool
}

func (o *ttLiveOps) do(op string) error {
	o.ops = append(o.ops, op)
	if o.fail[op] {
		return errors.New("tt: boom")
	}
	return nil
}

func ttVerb(add bool) string {
	if add {
		return "add"
	}
	return "del"
}

func (o *ttLiveOps) liveOps() netconf.Ops {
	return netconf.Ops{
		SetMTU: func(_ context.Context, mtu int, _ netconf.Config) error { return o.do(fmt.Sprint("mtu ", mtu)) },
		Address: func(_ context.Context, add bool, p netip.Prefix, _ netconf.Config) error {
			return o.do("addr " + ttVerb(add) + " " + p.String())
		},
		Route: func(_ context.Context, add bool, p netip.Prefix) error {
			return o.do("route " + ttVerb(add) + " " + p.String())
		},
	}
}

// ttLiveDevice returns a Device of dev, the TUN tun opened as cfg, with warnings, whose changes o records.
func ttLiveDevice(dev wgtun.Device, cfg netconf.Config, warnings []string, o *ttLiveOps) *device.Device {
	ops := o.liveOps()
	return device.New(dev, "tun", warnings, cfg, netconf.HeldOf(cfg, warnings), nil, func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return netconf.Apply(ctx, ops, cfg, now, to)
	})
}

// ttNopDev is a wgtun.Device that only has no events and closes.
type ttNopDev struct{ wgtun.Device }

func (ttNopDev) Events() <-chan wgtun.Event { return nil }
func (ttNopDev) Close() error               { return nil }

func ttLiveConfig(addrs, routes string) netconf.Config {
	return netconf.Config{Addresses: ttPrefixes(strings.Fields(addrs)...), MTU: 1500, Routes: ttPrefixes(strings.Fields(routes)...)}
}
