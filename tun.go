// Package tun opens a configured local TUN device, obtaining it from a privileged helper when the process is not root.
package tun

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/elevate"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/routes"
)

// HelperCommand is the subcommand Open runs the privileged helper as; the program must dispatch os.Args[1] == HelperCommand to Helper(os.Args[2:]).
const HelperCommand = "tun-helper"

// Config describes the TUN to open.
type Config struct {
	// Name names the interface, "tun" when empty. macOS ignores it and picks a utunN; Linux appends "%d" unless Name holds one, for the kernel to fill in;
	// Windows names the Wintun adapter and its tunnel type with it and derives the adapter's GUID from it.
	Name string `json:"name"`
	// Addresses are the TUN's own addresses with their subnets: one or two, at most one per family.
	Addresses []netip.Prefix `json:"addresses"`
	// MTU is the TUN's MTU, 1280 to 65535.
	MTU int `json:"mtu"`
	// Bypass lists the destinations left to the existing routes.
	// Nothing else is: a caller that wants loopback, link-local or multicast destinations off the TUN lists them here.
	// routes.DefaultBypass returns the reserved blocks such a caller would list.
	Bypass []netip.Prefix `json:"bypass,omitempty"`
	// Include lists the destinations within Bypass that are captured all the same, such as routes.DefaultInclude within routes.DefaultBypass.
	// A destination outside Bypass is captured whether listed or not.
	Include []netip.Prefix `json:"include,omitempty"`
}

// Device is an open, configured TUN.
type Device struct {
	wgtun.Device
	// Interface is the TUN's interface name.
	Interface string
	// Warnings describe the configuration that failed without failing Open.
	Warnings []string
}

// ErrDenied reports that the user declined the administrator prompt.
var ErrDenied = elevate.ErrDenied

// ErrUnsupported reports a platform without TUN support.
var ErrUnsupported = errors.ErrUnsupported

// name returns the interface name, defaulting to "tun".
func (cfg Config) name() string {
	if cfg.Name == "" {
		return "tun"
	}
	return cfg.Name
}

// nameGUID derives a UUID from name: SHA-256 of the namespaced name, cut to 16 bytes and marked version 8 (RFC 9562), variant 10.
func nameGUID(name string) [16]byte {
	sum := sha256.Sum256([]byte("github.com/wzshiming/tun\x00" + name))
	g := [16]byte(sum[:16])
	g[6] = g[6]&0x0f | 0x80
	g[8] = g[8]&0x3f | 0x80
	return g
}

// validateNameChars rejects a name with a path separator or control character, on every platform.
func validateNameChars(name string) error {
	if strings.ContainsAny(name, `/\`) || strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("tun: invalid interface name %q", name)
	}
	return nil
}

func validate(cfg Config) error {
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
	return nil
}

// CaptureRoutes returns the destinations Open captures, as prefixes sorted with IPv4 first: each family with an address, less Bypass but for Include, and less the subnets of Addresses.
func CaptureRoutes(cfg Config) []netip.Prefix {
	return routes.Captured(cfg.Addresses, slices.Concat(cfg.bypassed(), cfg.Addresses))
}

// bypassed returns the destinations left to the existing routes: Bypass less Include.
func (cfg Config) bypassed() []netip.Prefix {
	return routes.Less(cfg.Bypass, cfg.Include)
}

// installRoutes returns the routes Open adds to the TUN: CaptureRoutes with the subnets of Addresses left in, which saves the routes carving them out takes.
// Each address already routes its subnet into the TUN, so a route that is exactly such a subnet is left to it.
func installRoutes(cfg Config) []netip.Prefix {
	return slices.DeleteFunc(routes.Captured(cfg.Addresses, cfg.bypassed()), func(p netip.Prefix) bool {
		return slices.ContainsFunc(cfg.Addresses, func(a netip.Prefix) bool { return a.Masked() == p })
	})
}

// failureWarns reports whether a failed configuration step of the family only warns: an IPv6 one does when IPv4 is configured.
func failureWarns(cfg Config, v6 bool) bool {
	return v6 && slices.ContainsFunc(cfg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() })
}
