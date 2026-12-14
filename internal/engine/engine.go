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

	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/tun/internal/guid"
)

// Config is tun.Config, which converts to it, see there.
// It is what Open sends the helper, as JSON.
type Config struct {
	Name      string         `json:"name"`
	Addresses []netip.Prefix `json:"addresses"`
	MTU       int            `json:"mtu"`
	Routes    []netip.Prefix `json:"routes,omitempty"`

	Linux   LinuxConfig   `json:"linux,omitzero"`
	Windows WindowsConfig `json:"windows,omitzero"`
}

// LinuxConfig is tun.LinuxConfig, see there.
type LinuxConfig struct {
	Table        int  `json:"table,omitempty"`
	RulePriority int  `json:"rulePriority,omitempty"`
	StrictRoutes bool `json:"strictRoutes,omitempty"`
}

// WindowsConfig is tun.WindowsConfig, see there.
type WindowsConfig struct {
	RingCapacity int    `json:"ringCapacity,omitempty"`
	GUID         string `json:"guid,omitempty"`
}

// Device is tun.Device, which it converts to, see there.
type Device struct {
	wgtun.Device
	Interface string
	Warnings  []string

	live *live
}

// Unwrap returns the device Device wraps, which the stack looks through for the queues of a multi-queue TUN.
func (d *Device) Unwrap() wgtun.Device { return d.Device }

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
	if n := len(cfg.Addresses); n > 2 {
		return fmt.Errorf("tun: want at most 2 addresses, got %d", n)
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
	if err := validateRoutes(netset.Families(cfg.Addresses), cfg.Routes); err != nil {
		return err
	}
	// 252 to 255 are the tables compat, default, main and local.
	if cfg.Linux.Table < 0 || int64(cfg.Linux.Table) > math.MaxUint32 || cfg.Linux.Table >= 252 && cfg.Linux.Table <= 255 {
		return fmt.Errorf("tun: table %d is reserved or outside 1..4294967295", cfg.Linux.Table)
	}
	// The rules at RulePriority and the one after it must come before main's at 32766.
	if cfg.Linux.RulePriority < 0 || cfg.Linux.RulePriority > 32764 {
		return fmt.Errorf("tun: rule priority %d outside 1..32764", cfg.Linux.RulePriority)
	}
	// Wintun takes a power of two from 128 KiB to 64 MiB.
	if c := cfg.Windows.RingCapacity; c != 0 && (c < 0x20000 || c > 0x4000000 || c&(c-1) != 0) {
		return fmt.Errorf("tun: ring capacity %d is not a power of two from 131072 to 67108864", c)
	}
	if cfg.Windows.GUID != "" {
		if _, err := guid.Parse(cfg.Windows.GUID); err != nil {
			return fmt.Errorf("tun: %w", err)
		}
	}
	return nil
}

// validateRoutes reports a route that is invalid or not of families.
func validateRoutes(families netset.Prefixes, routes []netip.Prefix) error {
	for _, p := range routes {
		switch {
		case !p.IsValid():
			return fmt.Errorf("tun: invalid route %v", p)
		case !families.ContainsPrefix(p):
			return fmt.Errorf("tun: route %v is of a family without an address", p)
		}
	}
	return nil
}

// CaptureRoutes returns the set of the destinations Open captures: Routes less the subnets of Addresses, which the device keeps for itself.
func CaptureRoutes(cfg Config) netset.Prefixes {
	return netset.PrefixesOf(cfg.Routes...).Difference(netset.PrefixesOf(cfg.Addresses...))
}

// installRoutes returns the routes Open adds to the TUN: Routes in their simplest form, the fewest disjoint prefixes, but for one that is exactly the subnet of an address, which the address routes into the TUN already.
func installRoutes(cfg Config) []netip.Prefix {
	return slices.DeleteFunc(netset.PrefixesOf(cfg.Routes...).Prefixes(), func(p netip.Prefix) bool {
		return slices.ContainsFunc(cfg.Addresses, func(a netip.Prefix) bool { return a.Masked() == p })
	})
}

// failureWarns reports whether a failed configuration step of the family only warns: an IPv6 one does when IPv4 is configured.
func failureWarns(cfg Config, v6 bool) bool {
	return v6 && slices.ContainsFunc(cfg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() })
}
