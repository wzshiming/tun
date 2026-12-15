package device

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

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

// ttLiveDevice returns a Device opened as cfg, with warnings, whose changes o records.
func ttLiveDevice(cfg netconf.Config, warnings []string, o *ttLiveOps) *Device {
	ops := o.liveOps()
	return &Device{live: newLive(cfg, netconf.HeldOf(cfg, warnings), nil, func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return netconf.Apply(ctx, ops, cfg, now, to)
	})}
}

func ttLiveConfig(addrs, routes string) netconf.Config {
	return netconf.Config{Addresses: ttPrefixes(strings.Fields(addrs)...), MTU: 1500, Routes: ttPrefixes(strings.Fields(routes)...)}
}

func TestReconfigureRoutesAddsTheNewBeforeDeletingTheOld(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24 fd00::1/64", "1.0.0.0/8 10.0.0.0/24 2001:db8::/32")
	o := &ttLiveOps{}
	dev := ttLiveDevice(cfg, nil, o)
	if got, want := dev.Routes().Prefixes(), ttPrefixes("1.0.0.0/8", "2001:db8::/32"); !slices.Equal(got, want) {
		t.Fatalf("Routes before = %v, want %v", got, want)
	}
	to := cfg
	to.Routes = ttPrefixes("8.8.8.0/24", "2001:db8::/32")
	if w, err := dev.Reconfigure(t.Context(), to); err != nil || len(w) != 0 {
		t.Fatalf("Reconfigure = %q, %v", w, err)
	}
	if want := []string{"route add 8.8.8.0/24", "route del 1.0.0.0/8"}; !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q", o.ops, want)
	}
	if got, want := dev.Routes().Prefixes(), ttPrefixes("8.8.8.0/24", "2001:db8::/32"); !slices.Equal(got, want) {
		t.Errorf("Routes after = %v, want %v", got, want)
	}
	// Reconfiguring to what the TUN holds changes nothing.
	o.ops = nil
	if _, err := dev.Reconfigure(t.Context(), dev.Config()); err != nil || len(o.ops) != 0 {
		t.Errorf("Reconfigure(Config()) = %v with ops %q, want nothing to do", err, o.ops)
	}
}

func TestReconfigureMovesAnAddressKeepingItsFamilyWholeMeanwhile(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	o := &ttLiveOps{}
	dev := ttLiveDevice(cfg, nil, o)
	to := ttLiveConfig("10.9.0.1/24", "2.0.0.0/8")
	to.MTU = 1400
	if _, err := dev.Reconfigure(t.Context(), to); err != nil {
		t.Fatal(err)
	}
	want := []string{"mtu 1400", "addr add 10.9.0.1/24", "route add 2.0.0.0/8", "route del 1.0.0.0/8", "addr del 10.0.0.1/24"}
	if !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q", o.ops, want)
	}
	got := dev.Config()
	if !slices.Equal(got.Addresses, to.Addresses) || got.MTU != 1400 || !slices.Equal(got.Routes, to.Routes) {
		t.Errorf("netconf.Config = %+v, want the addresses, MTU and routes of %+v", got, to)
	}
}

func TestReconfigureAddsAFamilyAndTakesOneAway(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	o := &ttLiveOps{}
	dev := ttLiveDevice(cfg, nil, o)
	if _, err := dev.Reconfigure(t.Context(), ttLiveConfig("fd00::1/64", "2001:db8::/32")); err != nil {
		t.Fatal(err)
	}
	want := []string{"addr add fd00::1/64", "route add 2001:db8::/32", "route del 1.0.0.0/8", "addr del 10.0.0.1/24"}
	if !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q", o.ops, want)
	}
	// None is left at all: the TUN is only up.
	o.ops = nil
	if _, err := dev.Reconfigure(t.Context(), netconf.Config{MTU: 1500}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"route del 2001:db8::/32", "addr del fd00::1/64"}; !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q", o.ops, want)
	}
	if !dev.Routes().IsEmpty() || len(dev.Config().Addresses) != 0 {
		t.Errorf("netconf.Config = %+v, want no address or route", dev.Config())
	}
}

func TestReconfigureThatFailsKeepsWhatItChanged(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	o := &ttLiveOps{fail: map[string]bool{"route add 5.0.0.0/8": true}}
	dev := ttLiveDevice(cfg, nil, o)
	if _, err := dev.Reconfigure(t.Context(), ttLiveConfig("10.0.0.1/24", "3.0.0.0/8 5.0.0.0/8")); err == nil || !strings.Contains(err.Error(), "5.0.0.0/8") {
		t.Fatalf("Reconfigure = %v, want the failure of the route to 5.0.0.0/8", err)
	}
	if got, want := dev.Config().Routes, ttPrefixes("1.0.0.0/8", "3.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v: the old route stays as the new ones fail", got, want)
	}
}

func TestReconfigureOnlyWarnsOfIPv6BesideIPv4(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	o := &ttLiveOps{fail: map[string]bool{"addr add fd00::1/64": true}}
	dev := ttLiveDevice(cfg, nil, o)
	w, err := dev.Reconfigure(t.Context(), ttLiveConfig("10.0.0.1/24 fd00::1/64", "1.0.0.0/8 2001:db8::/32"))
	if err != nil || len(w) != 1 || !strings.HasPrefix(w[0], "ipv6: add address fd00::1/64") {
		t.Fatalf("Reconfigure = %q, %v, want an IPv6 warning", w, err)
	}
	if want := []string{"addr add fd00::1/64"}; !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q: the rest of IPv6 left out", o.ops, want)
	}
	if got := dev.Config(); !slices.Equal(got.Addresses, cfg.Addresses) || !slices.Equal(got.Routes, cfg.Routes) {
		t.Errorf("netconf.Config = %+v, want IPv4 alone", got)
	}
}

func TestReconfigureStartsFromWhatOpenHeld(t *testing.T) {
	// Open warned of IPv6, which the TUN holds nothing of then: Reconfigure retries it.
	cfg := ttLiveConfig("10.0.0.1/24 fd00::1/64", "1.0.0.0/8 2001:db8::/32")
	o := &ttLiveOps{}
	dev := ttLiveDevice(cfg, []string{"ipv6: boom"}, o)
	if got, want := dev.Routes().Prefixes(), ttPrefixes("1.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
	if _, err := dev.Reconfigure(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if want := []string{"addr add fd00::1/64", "route add 2001:db8::/32"}; !slices.Equal(o.ops, want) {
		t.Errorf("ops = %q, want %q", o.ops, want)
	}
}

func TestReconfigureRefusesBeforeAnyChange(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "")
	for name, mutate := range map[string]func(*netconf.Config){
		"a route without an address": func(c *netconf.Config) { c.Routes = ttPrefixes("2001:db8::/32") },
		"another name":               func(c *netconf.Config) { c.Name = "other" },
		"another table":              func(c *netconf.Config) { c.Linux.Table = 7 },
		"another ring capacity":      func(c *netconf.Config) { c.Windows.RingCapacity = 1 << 20 },
	} {
		t.Run(name, func(t *testing.T) {
			o := &ttLiveOps{}
			dev := ttLiveDevice(cfg, nil, o)
			to := cfg
			mutate(&to)
			if _, err := dev.Reconfigure(t.Context(), to); err == nil || len(o.ops) != 0 {
				t.Errorf("Reconfigure = %v with ops %q, want a refusal before any change", err, o.ops)
			}
		})
	}
}

func TestReconfigureOfADeviceOpenDidNotReturnFails(t *testing.T) {
	if _, err := (&Device{}).Reconfigure(t.Context(), netconf.Config{MTU: 1500}); err == nil {
		t.Error("Reconfigure succeeded")
	}
	if !(&Device{}).Routes().IsEmpty() {
		t.Error("Routes not empty")
	}
}

func TestReconfigureThatLeavesTheTUNUnknownKeepsWhatWasKnown(t *testing.T) {
	cfg := ttLiveConfig("10.0.0.1/24", "1.0.0.0/8")
	dev := &Device{live: newLive(cfg, netconf.HeldOf(cfg, nil), nil, func(context.Context, netconf.Held, netconf.Config) (*netconf.Held, []string, error) {
		return nil, nil, errors.New("tt: helper gone")
	})}
	if _, err := dev.Reconfigure(t.Context(), ttLiveConfig("10.0.0.1/24", "2.0.0.0/8")); err == nil {
		t.Fatal("Reconfigure succeeded")
	}
	if got, want := dev.Routes().Prefixes(), ttPrefixes("1.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
}

// ttEventDev is a wgtun.Device whose events are those sent to events.
type ttEventDev struct {
	wgtun.Device
	events chan wgtun.Event
}

func (d *ttEventDev) Events() <-chan wgtun.Event { return d.events }
func (d *ttEventDev) Close() error {
	close(d.events)
	return nil
}

func TestReconfigureOfTheMTUAnnouncesItOnTheDevice(t *testing.T) {
	src := &ttEventDev{events: make(chan wgtun.Event, 1)}
	src.events <- wgtun.EventUp
	ld := newLiveDevice(src, 1500, nil)
	cfg := ttLiveConfig("10.0.0.1/24", "")
	o := &ttLiveOps{}
	ops := o.liveOps()
	dev := &Device{Device: ld, live: newLive(cfg, netconf.HeldOf(cfg, nil), ld, func(ctx context.Context, now netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return netconf.Apply(ctx, ops, cfg, now, to)
	})}
	next := func() wgtun.Event {
		select {
		case e := <-ld.Events():
			return e
		case <-time.After(5 * time.Second):
			t.Fatal("no event within 5s")
			return 0
		}
	}
	if e := next(); e != wgtun.EventUp {
		t.Errorf("first event = %v, want the device's own EventUp", e)
	}
	to := cfg
	to.MTU = 9000
	if _, err := dev.Reconfigure(t.Context(), to); err != nil {
		t.Fatal(err)
	}
	if mtu, _ := ld.MTU(); mtu != 9000 {
		t.Errorf("MTU = %d, want 9000", mtu)
	}
	if e := next(); e != wgtun.EventMTUUpdate {
		t.Errorf("event = %v, want EventMTUUpdate", e)
	}
	ld.Close()
	if _, ok := <-ld.Events(); ok {
		t.Error("Events still open after Close")
	}
	ld.setMTU(1280) // after Close, no event and no panic
}
