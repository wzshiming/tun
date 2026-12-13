package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/netflow/netset"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Public returns d as package tun exposes it, a *tun.Device; package tun sets it, for package elevated, which converts the Device of OpenElevated with it.
var Public func(d *Device) any

// held is what a TUN holds of its configuration: what Reconfigure changes.
type held struct {
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	MTU       int            `json:"mtu"`
	// Installed are the routes in the TUN, as installRoutes gives them.
	Installed []netip.Prefix `json:"installed,omitempty"`
}

// heldOf returns what a TUN configured as cfg is, with warnings, holds: a family whose configuration only warned holds nothing, as far as Reconfigure goes.
func heldOf(cfg Config, warnings []string) held {
	v6 := !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, "ipv6: ") })
	keep := func(p netip.Prefix) bool { return v6 || p.Addr().Is4() }
	return held{
		Addresses: slices.DeleteFunc(slices.Clone(cfg.Addresses), func(p netip.Prefix) bool { return !keep(p) }),
		MTU:       cfg.MTU,
		Installed: slices.DeleteFunc(installRoutes(cfg), func(p netip.Prefix) bool { return !keep(p) }),
	}
}

// config returns base with what h holds in place of its Addresses, MTU and Routes.
func (h held) config(base Config) Config {
	base.Addresses, base.MTU, base.Routes = slices.Clone(h.Addresses), h.MTU, slices.Clone(h.Installed)
	return base
}

// live is the configuration a Device holds, which Reconfigure changes.
type live struct {
	// base is the Config the TUN was opened with, whose fields but Addresses, MTU and Routes stay.
	base Config
	// mu makes one change at a time.
	mu  sync.Mutex
	now atomic.Pointer[held]
	// apply changes the configuration of the TUN from what it holds to to, returning what it holds then, as far as it got on failure;
	// nil for a failure that leaves it unknown, as one in reaching a helper, which keeps what was known before.
	apply func(ctx context.Context, now held, to Config) (*held, []string, error)
	// dev, when set, takes the MTU the TUN holds.
	dev *liveDevice
}

func newLive(base Config, h held, dev *liveDevice, apply func(context.Context, held, Config) (*held, []string, error)) *live {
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
func (d *Device) Config() Config {
	if d.live == nil {
		return Config{}
	}
	return d.live.now.Load().config(d.live.base)
}

// errNotLive is the error of Reconfigure on a Device that Open did not return.
var errNotLive = errors.New("tun: the device was not opened by Open")

// Reconfigure changes the addresses, MTU and routes of the TUN to those of cfg, whose other fields have to be those the TUN was opened with; see tun.Device.Reconfigure.
func (d *Device) Reconfigure(ctx context.Context, cfg Config) (warnings []string, err error) {
	if d.live == nil {
		return nil, errNotLive
	}
	l := d.live
	if err := Validate(cfg); err != nil {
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
func (d *Device) held() held {
	if d.live == nil {
		return held{}
	}
	return *d.live.now.Load()
}

// heldReply returns what the TUN holds for the reply of a helper, nil when the device does not know.
func (d *Device) heldReply() *held {
	if d.live == nil {
		return nil
	}
	h := d.held()
	return &h
}

// liveOps carry out the steps of a change of a TUN's configuration in this process, each its own; applyLocal orders them.
type liveOps struct {
	// setMTU sets the MTU of the families of to's addresses, or of the TUN.
	setMTU func(ctx context.Context, mtu int, to Config) error
	// address adds or deletes p; a family's address may change by adding the new one before deleting the old, to being the Config it goes to.
	address func(ctx context.Context, add bool, p netip.Prefix, to Config) error
	route   func(ctx context.Context, add bool, p netip.Prefix) error
	// addRules, when set, returns the steps that add the rules of to that from lacks.
	addRules func(from, to Config) []liveStep
	// dropRules, when set, deletes the rules of from that to lacks once its routes are gone.
	dropRules func(from, to Config) error
	// after, when set, runs once all is applied; its warning does not fail the change.
	after func(ctx context.Context, from, to Config) (warning string)
}

// liveStep is a step of liveOps that names itself.
type liveStep struct {
	what string
	v6   bool
	do   func(ctx context.Context) error
}

// applyLocal changes the configuration of a TUN of this process from what it holds, now, to to, in an order that keeps it whole meanwhile:
// the MTU, the new addresses, the new routes and rules, then the old routes, rules and addresses go.
// Like Open, it only warns of an IPv6 step that fails when IPv4 is configured, and then leaves the rest of IPv6 out.
func applyLocal(ctx context.Context, ops liveOps, base Config, now held, to Config) (*held, []string, error) {
	h := held{Addresses: slices.Clone(now.Addresses), MTU: now.MTU, Installed: slices.Clone(now.Installed)}
	from := now.config(base)
	skip6 := false
	var warnings []string
	// step carries out do unless its family was left out, returning whether it succeeded, or the error that ends the change.
	step := func(v6 bool, what string, do func() error) (bool, error) {
		if v6 && skip6 {
			return false, nil
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		err := do()
		if err == nil {
			return true, nil
		}
		if v6 && failureWarns(to, true) {
			warnings = append(warnings, fmt.Sprintf("ipv6: %s: %v", what, err))
			skip6 = true
			return false, nil
		}
		return false, fmt.Errorf("tun: %s: %w", what, err)
	}
	fail := func(err error) (*held, []string, error) { return &h, warnings, err }

	if to.MTU != h.MTU {
		if _, err := step(false, fmt.Sprint("set mtu ", to.MTU), func() error { return ops.setMTU(ctx, to.MTU, to) }); err != nil {
			return fail(err)
		}
		h.MTU = to.MTU
	}
	for _, a := range to.Addresses {
		if slices.Contains(h.Addresses, a) {
			continue
		}
		ok, err := step(a.Addr().Is6(), "add address "+a.String(), func() error { return ops.address(ctx, true, a, to) })
		if err != nil {
			return fail(err)
		}
		if ok {
			h.Addresses = append(h.Addresses, a)
		}
	}
	// What to holds, but for a family left out.
	keep := func(p netip.Prefix) bool { return !skip6 || p.Addr().Is4() }
	target := to
	target.Addresses = slices.DeleteFunc(slices.Clone(to.Addresses), func(p netip.Prefix) bool { return !keep(p) })
	want := slices.DeleteFunc(installRoutes(to), func(p netip.Prefix) bool { return !keep(p) })
	for _, p := range want {
		if slices.Contains(h.Installed, p) {
			continue
		}
		ok, err := step(p.Addr().Is6(), "add route "+p.String(), func() error { return ops.route(ctx, true, p) })
		if err != nil {
			return fail(err)
		}
		if ok {
			h.Installed = append(h.Installed, p)
		}
	}
	if ops.addRules != nil {
		for _, s := range ops.addRules(from, target) {
			if s.v6 && skip6 {
				continue
			}
			if _, err := step(s.v6, s.what, func() error { return s.do(ctx) }); err != nil {
				return fail(err)
			}
		}
	}
	for _, p := range slices.Clone(h.Installed) {
		if slices.Contains(want, p) {
			continue
		}
		// Deleting what IPv6 holds goes on when IPv6 is left out: it is no longer wanted either way.
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := ops.route(ctx, false, p); err != nil {
			return fail(fmt.Errorf("tun: delete route %v: %w", p, err))
		}
		h.Installed = slices.DeleteFunc(h.Installed, func(q netip.Prefix) bool { return q == p })
	}
	if ops.dropRules != nil {
		if err := ops.dropRules(from, target); err != nil {
			return fail(err)
		}
	}
	for _, a := range slices.Clone(h.Addresses) {
		if slices.Contains(to.Addresses, a) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if err := ops.address(ctx, false, a, to); err != nil {
			return fail(fmt.Errorf("tun: delete address %v: %w", a, err))
		}
		h.Addresses = slices.DeleteFunc(h.Addresses, func(q netip.Prefix) bool { return q == a })
	}
	if ops.after != nil {
		if w := ops.after(ctx, from, h.config(base)); w != "" {
			warnings = append(warnings, w)
		}
	}
	return &h, warnings, nil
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

func (d *liveDevice) MTU() (int, error)          { return int(d.mtu.Load()), nil }

// Unwrap returns the TUN device itself, for the methods of its own, as the LUID of a Wintun adapter.
func (d *liveDevice) Unwrap() wgtun.Device { return d.Device }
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
	Config Config `json:"config"`
}

// reconfigureReply is a helper's answer to a reconfigureRequest: what the TUN holds then, and the outcome of Reconfigure.
type reconfigureReply struct {
	Held     held     `json:"held"`
	Warnings []string `json:"warnings,omitempty"`
	Error    string   `json:"error,omitempty"`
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
func fromReply(rep reconfigureReply) (*held, []string, error) {
	if rep.Error != "" {
		return &rep.Held, rep.Warnings, errors.New(rep.Error)
	}
	return &rep.Held, rep.Warnings, nil
}
