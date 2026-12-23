package device

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/netflow/netset"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// Apply changes the configuration of a TUN from what it holds, now, to to, returning what it holds then, as far as it got on failure;
// nil for a failure that leaves it unknown, as one in reaching the process that holds the TUN, which keeps what was known before.
type Apply func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error)

// New returns the Device of the TUN dev, of interface name, which another process opened as base, with warnings, and which holds h:
// its MTU is that of h, Reconfigure changes the TUN with apply, and closing it closes dev and then runs release, when set, once.
func New(dev wgtun.Device, name string, warnings []string, base netconf.Config, h netconf.Held, release func() error, apply Apply) *Device {
	ld := newLiveDevice(dev, h.MTU, release)
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: newLive(base, h, ld, apply)}
}

// live is the configuration a Device holds, which Reconfigure changes.
type live struct {
	// base is the Config the TUN was opened with, whose fields but Addresses, MTU and Routes stay.
	base netconf.Config
	// mu makes one change at a time.
	mu    sync.Mutex
	now   atomic.Pointer[netconf.Held]
	apply Apply
	// dev, when set, takes the MTU the TUN holds.
	dev *liveDevice
}

func newLive(base netconf.Config, h netconf.Held, dev *liveDevice, apply Apply) *live {
	l := &live{base: base, apply: apply, dev: dev}
	l.now.Store(&h)
	return l
}

// Routes returns the set of the destinations the TUN captures: its routes less the subnets of its addresses.
func (d *Device) Routes() netset.Prefixes {
	if d.live == nil {
		return netset.Prefixes{}
	}
	h := d.live.now.Load()
	return netset.PrefixesOf(h.Installed...).Difference(netset.PrefixesOf(h.Addresses...))
}

// HasAddress reports whether addr is one of the TUN's own addresses, those it holds now.
func (d *Device) HasAddress(addr netip.Addr) bool {
	if d.live == nil {
		return false
	}
	for _, p := range d.live.now.Load().Addresses {
		if p.Addr() == addr {
			return true
		}
	}
	return false
}

// Config returns the Config the TUN holds: the one it was opened with, with the addresses, MTU and routes it holds now.
func (d *Device) Config() netconf.Config {
	if d.live == nil {
		return netconf.Config{}
	}
	return d.live.now.Load().Config(d.live.base)
}

// errNotLive is the error of Reconfigure on a Device that Open did not return.
var errNotLive = errors.New("tun: the device was not opened by Open")

// Reconfigure changes the addresses, MTU and routes of the TUN to those of cfg, whose other fields have to be those the TUN was opened with; see the Reconfigure of package tun.
func (d *Device) Reconfigure(ctx context.Context, cfg netconf.Config) (warnings []string, err error) {
	if d.live == nil {
		return nil, errNotLive
	}
	l := d.live
	if err := netconf.Validate(cfg); err != nil {
		return nil, err
	}
	if cfg.Name != l.base.Name || cfg.Linux != l.base.Linux || cfg.Windows != l.base.Windows {
		return nil, errors.New("tun: only the addresses, MTU and routes of an open TUN change")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	h, warnings, err := l.apply(ctx, *l.now.Load(), cfg)
	if h != nil {
		l.now.Store(h)
		if l.dev != nil {
			l.dev.setMTU(h.MTU)
		}
	}
	return warnings, err
}

// Held returns what the TUN holds of its configuration, nil for a Device that neither Open nor New returned.
func (d *Device) Held() *netconf.Held {
	if d.live == nil {
		return nil
	}
	h := *d.live.now.Load()
	return &h
}

// liveDevice is the TUN of a Device opened in this process or handed over by another process: its MTU is the one the TUN holds, and its Events carry an EventMTUUpdate as that changes.
// Closing it closes the TUN and then runs release, when set, once.
type liveDevice struct {
	wgtun.Device
	mtu    atomic.Int64
	events chan wgtun.Event
	// mu guards sending to events against closing it.
	mu      sync.Mutex
	closed  bool
	once    sync.Once
	release func() error
}

func newLiveDevice(dev wgtun.Device, mtu int, release func() error) *liveDevice {
	d := &liveDevice{Device: dev, events: make(chan wgtun.Event, 8), release: release}
	d.mtu.Store(int64(mtu))
	if src := dev.Events(); src != nil {
		go func() {
			for e := range src {
				d.events <- e
			}
			d.mu.Lock()
			d.closed = true
			close(d.events)
			d.mu.Unlock()
		}()
	}
	return d
}

func (d *liveDevice) MTU() (int, error) { return int(d.mtu.Load()), nil }

// Unwrap returns the TUN device itself, for the methods of its own, as the LUID of a Wintun adapter.
func (d *liveDevice) Unwrap() wgtun.Device       { return d.Device }
func (d *liveDevice) Events() <-chan wgtun.Event { return d.events }

// setMTU makes mtu the device's, announcing a change with an EventMTUUpdate; one already waiting announces it as well.
func (d *liveDevice) setMTU(mtu int) {
	if d.mtu.Swap(int64(mtu)) == int64(mtu) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	select {
	case d.events <- wgtun.EventMTUUpdate:
	default:
	}
}

func (d *liveDevice) Close() error {
	err := d.Device.Close()
	var rerr error
	d.once.Do(func() {
		if d.release != nil {
			rerr = d.release()
		}
	})
	return errors.Join(err, rerr)
}
