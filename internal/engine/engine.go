// Package engine is the TUN of package tun: it opens and configures the device, obtaining it from a privileged helper when the process is not root and the caller gives one, and removes what a run left behind.
package engine

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/netflow/prefixes"

	"github.com/wzshiming/tun/internal/guid"
)

// Config is tun.Config, which converts to it, see there.
// It is what Open sends the helper, as JSON.
type Config struct {
	Name      string         `json:"name"`
	Addresses []netip.Prefix `json:"addresses"`
	MTU       int            `json:"mtu"`
	Bypass    []netip.Prefix `json:"bypass,omitempty"`
	Include   []netip.Prefix `json:"include,omitempty"`

	Table        int    `json:"table,omitempty"`
	RulePriority int    `json:"rulePriority,omitempty"`
	RingCapacity int    `json:"ringCapacity,omitempty"`
	GUID         string `json:"guid,omitempty"`
}

// Device is tun.Device, which it converts to, see there.
type Device struct {
	wgtun.Device
	Interface string
	Warnings  []string
}

// ErrNotElevated is the error of Open and Clean in a process without administrator privileges, which they need and do not prompt for; OpenElevated and CleanElevated prompt.
var ErrNotElevated = errors.New("tun: configuring the TUN needs administrator privileges; run as root/administrator, or use package github.com/wzshiming/tun/elevated, which prompts for them")

// ErrUnsupported reports a platform without TUN support.
var ErrUnsupported = errors.ErrUnsupported

// name returns the interface name, defaulting to "tun".
func (cfg Config) name() string {
	if cfg.Name == "" {
		return "tun"
	}
	return cfg.Name
}

// validateNameChars rejects a name with a path separator or control character, on every platform.
func validateNameChars(name string) error {
	if strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("tun: invalid interface name %q", name)
	}
	return nil
}

// Validate reports what of cfg Open would refuse.
func Validate(cfg Config) error {
	if err := validateName(cfg.Name); err != nil {
		return err
	}
	if n := len(cfg.Addresses); n < 1 || n > 2 {
		return fmt.Errorf("tun: want 1 or 2 addresses, got %d", n)
	}
	for i, p := range cfg.Addresses {
		a := p.Addr()
		switch {
		case !p.IsValid():
			return fmt.Errorf("tun: invalid address %v", p)
		case p.Bits() == 0:
			return fmt.Errorf("tun: address[%d] %v has prefix length 0", i, p)
		case a.Is4In6():
			return fmt.Errorf("tun: address %v is IPv4-mapped", p)
		case a.IsLoopback(), a.IsMulticast(), a.IsUnspecified(), a.IsLinkLocalUnicast():
			return fmt.Errorf("tun: address %v is loopback, multicast, unspecified or link-local", p)
		case p.Bits() < a.BitLen() && a == p.Masked().Addr():
			return fmt.Errorf("tun: address %v has no host bits", p)
		}
	}
	if len(cfg.Addresses) == 2 && cfg.Addresses[0].Addr().Is4() == cfg.Addresses[1].Addr().Is4() {
		return fmt.Errorf("tun: addresses %v and %v share a family", cfg.Addresses[0], cfg.Addresses[1])
	}
	if cfg.MTU < 1280 || cfg.MTU > 65535 {
		return fmt.Errorf("tun: MTU %d outside 1280..65535", cfg.MTU)
	}
	for _, p := range cfg.Bypass {
		if !p.IsValid() {
			return fmt.Errorf("tun: invalid bypass prefix %v", p)
		}
	}
	for _, p := range cfg.Include {
		if !p.IsValid() {
			return fmt.Errorf("tun: invalid include prefix %v", p)
		}
	}
	// 252 to 255 are the tables compat, default, main and local.
	if cfg.Table < 0 || int64(cfg.Table) > math.MaxUint32 || cfg.Table >= 252 && cfg.Table <= 255 {
		return fmt.Errorf("tun: table %d is reserved or outside 1..4294967295", cfg.Table)
	}
	// The rules at RulePriority and the one after it must come before main's at 32766.
	if cfg.RulePriority < 0 || cfg.RulePriority > 32764 {
		return fmt.Errorf("tun: rule priority %d outside 1..32764", cfg.RulePriority)
	}
	// Wintun takes a power of two from 128 KiB to 64 MiB.
	if c := cfg.RingCapacity; c != 0 && (c < 0x20000 || c > 0x4000000 || c&(c-1) != 0) {
		return fmt.Errorf("tun: ring capacity %d is not a power of two from 131072 to 67108864", c)
	}
	if cfg.GUID != "" {
		if _, err := guid.Parse(cfg.GUID); err != nil {
			return fmt.Errorf("tun: %w", err)
		}
	}
	return nil
}

// CaptureRoutes returns the destinations Open captures, as prefixes sorted with IPv4 first: each family with an address, less Bypass but for Include, and less the subnets of Addresses.
func CaptureRoutes(cfg Config) []netip.Prefix {
	return prefixes.Difference(prefixes.Families(cfg.Addresses), slices.Concat(cfg.bypassed(), cfg.Addresses))
}

// bypassed returns the destinations left to the existing routes: Bypass less Include.
func (cfg Config) bypassed() []netip.Prefix {
	return prefixes.Difference(cfg.Bypass, cfg.Include)
}

// installRoutes returns the routes Open adds to the TUN: CaptureRoutes with the subnets of Addresses left in, which saves the routes carving them out takes.
// Each address already routes its subnet into the TUN, so a route that is exactly such a subnet is left to it.
func installRoutes(cfg Config) []netip.Prefix {
	return slices.DeleteFunc(prefixes.Difference(prefixes.Families(cfg.Addresses), cfg.bypassed()), func(p netip.Prefix) bool {
		return slices.ContainsFunc(cfg.Addresses, func(a netip.Prefix) bool { return a.Masked() == p })
	})
}

// failureWarns reports whether a failed configuration step of the family only warns: an IPv6 one does when IPv4 is configured.
func failureWarns(cfg Config, v6 bool) bool {
	return v6 && slices.ContainsFunc(cfg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() })
}
