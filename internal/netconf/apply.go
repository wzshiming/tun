package netconf

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Held is what a TUN holds of its configuration: what Reconfigure changes.
type Held struct {
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	MTU       int            `json:"mtu"`
	// Installed are the routes in the TUN, as installRoutes gives them.
	Installed []netip.Prefix `json:"installed,omitempty"`
}

// HeldOf returns what a TUN configured as cfg is, with warnings, holds: a family whose configuration only warned holds nothing, as far as Reconfigure goes.
func HeldOf(cfg Config, warnings []string) Held {
	v6 := !slices.ContainsFunc(warnings, func(w string) bool { return strings.HasPrefix(w, "ipv6: ") })
	keep := func(p netip.Prefix) bool { return v6 || p.Addr().Is4() }
	return Held{
		Addresses: slices.DeleteFunc(slices.Clone(cfg.Addresses), func(p netip.Prefix) bool { return !keep(p) }),
		MTU:       cfg.MTU,
		Installed: slices.DeleteFunc(installRoutes(cfg), func(p netip.Prefix) bool { return !keep(p) }),
	}
}

// Config returns base with what h holds in place of its Addresses, MTU and Routes.
func (h Held) Config(base Config) Config {
	base.Addresses, base.MTU, base.Routes = slices.Clone(h.Addresses), h.MTU, slices.Clone(h.Installed)
	return base
}

// Ops carry out the steps of a change of a TUN's configuration, each its own; Apply orders them.
type Ops struct {
	// SetMTU sets the MTU of the families of to's addresses, or of the TUN.
	SetMTU func(ctx context.Context, mtu int, to Config) error
	// Address adds or deletes p; a family's address may change by adding the new one before deleting the old, to being the Config it goes to.
	Address func(ctx context.Context, add bool, p netip.Prefix, to Config) error
	Route   func(ctx context.Context, add bool, p netip.Prefix) error
	// AddRules, when set, returns the steps that add the rules of to that from lacks.
	AddRules func(from, to Config) []Step
	// DropRules, when set, deletes the rules of from that to lacks once its routes are gone.
	DropRules func(from, to Config) error
	// After, when set, runs once all is applied; its warning does not fail the change.
	After func(ctx context.Context, from, to Config) (warning string)
}

// Step is a step of Ops that names itself.
type Step struct {
	What string
	V6   bool
	Do   func(ctx context.Context) error
}

// Apply changes the configuration of a TUN opened as base from what it holds, now, to to, with ops, in an order that keeps it whole meanwhile:
// the MTU, the new addresses, the new routes and rules, then the old routes, rules and addresses go.
// Like Open, it only warns of an IPv6 step that fails when IPv4 is configured, and then leaves the rest of IPv6 out.
func Apply(ctx context.Context, ops Ops, base Config, now Held, to Config) (*Held, []string, error) {
	h := Held{Addresses: slices.Clone(now.Addresses), MTU: now.MTU, Installed: slices.Clone(now.Installed)}
	from := now.Config(base)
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
	fail := func(err error) (*Held, []string, error) { return &h, warnings, err }

	if to.MTU != h.MTU {
		if _, err := step(false, fmt.Sprint("set mtu ", to.MTU), func() error { return ops.SetMTU(ctx, to.MTU, to) }); err != nil {
			return fail(err)
		}
		h.MTU = to.MTU
	}
	for _, a := range to.Addresses {
		if slices.Contains(h.Addresses, a) {
			continue
		}
		ok, err := step(a.Addr().Is6(), "add address "+a.String(), func() error { return ops.Address(ctx, true, a, to) })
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
		ok, err := step(p.Addr().Is6(), "add route "+p.String(), func() error { return ops.Route(ctx, true, p) })
		if err != nil {
			return fail(err)
		}
		if ok {
			h.Installed = append(h.Installed, p)
		}
	}
	if ops.AddRules != nil {
		for _, s := range ops.AddRules(from, target) {
			if s.V6 && skip6 {
				continue
			}
			if _, err := step(s.V6, s.What, func() error { return s.Do(ctx) }); err != nil {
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
		if err := ops.Route(ctx, false, p); err != nil {
			return fail(fmt.Errorf("tun: delete route %v: %w", p, err))
		}
		h.Installed = slices.DeleteFunc(h.Installed, func(q netip.Prefix) bool { return q == p })
	}
	if ops.DropRules != nil {
		if err := ops.DropRules(from, target); err != nil {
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
		if err := ops.Address(ctx, false, a, to); err != nil {
			return fail(fmt.Errorf("tun: delete address %v: %w", a, err))
		}
		h.Addresses = slices.DeleteFunc(h.Addresses, func(q netip.Prefix) bool { return q == a })
	}
	if ops.After != nil {
		if w := ops.After(ctx, from, h.Config(base)); w != "" {
			warnings = append(warnings, w)
		}
	}
	return &h, warnings, nil
}
