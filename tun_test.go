package tun

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/prefixes"

	"github.com/wzshiming/tun/internal/engine"
)

func TestHelperCommandIsTunHelper(t *testing.T) {
	if HelperCommand != "tun-helper" {
		t.Errorf("HelperCommand = %q, want tun-helper", HelperCommand)
	}
}

// TestDefaultConfigIsValid checks that DefaultConfig opens as it is, that it leaves the blocks of prefixes.Reserved to the existing routes, as tproxy does, and that it captures the NAT64 prefix, which is not among them.
func TestDefaultConfigIsValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := engine.Validate(engine.Config(cfg)); err != nil {
		t.Fatalf("Validate(DefaultConfig()) = %v", err)
	}
	if !slices.Equal(cfg.Bypass, prefixes.Reserved()) || len(cfg.Include) != 0 {
		t.Errorf("DefaultConfig() bypasses %v and includes %v, want prefixes.Reserved and nothing", cfg.Bypass, cfg.Include)
	}
	lan := netip.MustParseAddr("192.168.1.1")
	if slices.ContainsFunc(CaptureRoutes(cfg), func(p netip.Prefix) bool { return p.Contains(lan) }) {
		t.Errorf("CaptureRoutes(DefaultConfig()) captures %v, a private address", lan)
	}
	nat64 := netip.MustParseAddr("64:ff9b::c000:201")
	if !slices.ContainsFunc(CaptureRoutes(cfg), func(p netip.Prefix) bool { return p.Contains(nat64) }) {
		t.Errorf("CaptureRoutes(DefaultConfig()) leaves %v, an IPv4 host behind NAT64, uncaptured", nat64)
	}
}
