package engine

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/netflow/netset"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// Public returns d as package tun exposes it, a *tun.Device; package tun sets it, for package elevated, which converts the Device of OpenElevated with it.
var Public func(d *Device) any

// live is the configuration a Device holds, which Reconfigure changes.
type live struct {
	// base is the Config the TUN was opened with, whose fields but Addresses, MTU and Routes stay.
	base netconf.Config
	// mu makes one change at a time.
	mu  sync.Mutex
	now atomic.Pointer[netconf.Held]
	// apply changes the configuration of the TUN from what it holds to to, returning what it holds then, as far as it got on failure;
	// nil for a failure that leaves it unknown, as one in reaching a helper, which keeps what was known before.
	apply func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error)
	// dev, when set, takes the MTU the TUN holds.
	dev *liveDevice
}

func newLive(base netconf.Config, h netconf.Held, dev *liveDevice, apply func(context.Context, netconf.Held, netconf.Config) (*netconf.Held, []string, error)) *live {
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

// Config returns the Config the TUN holds: the one it was opened with, with the addresses, MTU and routes it holds now.
func (d *Device) Config() netconf.Config {
	if d.live == nil {
		return netconf.Config{}
	}
	return d.live.now.Load().Config(d.live.base)
}

// errNotLive is the error of Reconfigure on a Device that Open did not return.
var errNotLive = errors.New("tun: the device was not opened by Open")

// Reconfigure changes the addresses, MTU and routes of the TUN to those of cfg, whose other fields have to be those the TUN was opened with; see tun.Device.Reconfigure.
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

// held returns what the TUN holds.
func (d *Device) held() netconf.Held {
	if d.live == nil {
		return netconf.Held{}
	}
	return *d.live.now.Load()
}

// heldReply returns what the TUN holds for the reply of a helper, nil when the device does not know.
func (d *Device) heldReply() *netconf.Held {
	if d.live == nil {
		return nil
	}
	h := d.held()
	return &h
}

// liveDevice is the TUN of a Device opened in this process or handed over by a helper: its MTU is the one the TUN holds, and its Events carry an EventMTUUpdate as that changes.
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

// reconfigureRequest asks a helper to Reconfigure the TUN it holds.
type reconfigureRequest struct {
	Config netconf.Config `json:"config"`
}

// reconfigureReply is a helper's answer to a reconfigureRequest: what the TUN holds then, and the outcome of Reconfigure.
type reconfigureReply struct {
	Held     netconf.Held `json:"held"`
	Warnings []string     `json:"warnings,omitempty"`
	Error    string       `json:"error,omitempty"`
}

// answerReconfigure carries out req on dev and returns the reply.
func answerReconfigure(dev *Device, req reconfigureRequest) reconfigureReply {
	ctx, cancel := context.WithTimeout(context.Background(), helperDeadline)
	defer cancel()
	warnings, err := dev.Reconfigure(ctx, req.Config)
	rep := reconfigureReply{Held: dev.held(), Warnings: warnings}
	if err != nil {
		rep.Error = err.Error()
	}
	return rep
}

// fromReply returns what rep says of a Reconfigure a helper carried out.
func fromReply(rep reconfigureReply) (*netconf.Held, []string, error) {
	if rep.Error != "" {
		return &rep.Held, rep.Warnings, errors.New(rep.Error)
	}
	return &rep.Held, rep.Warnings, nil
}
