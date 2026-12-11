package tun

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/tun/internal/unrouted"

	"github.com/wzshiming/tun/internal/engine"
)

func TestHelperCommandIsTunHelper(t *testing.T) {
	if HelperCommand != "tun-helper" {
		t.Errorf("HelperCommand = %q, want tun-helper", HelperCommand)
	}
}

// TestDefaultConfigIsValid checks that DefaultConfig opens as it is, that it leaves only the blocks of unrouted.Prefixes to the existing routes, private networks captured,
// and that it captures the NAT64 prefix within them.
func TestDefaultConfigIsValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := engine.Validate(engine.Config(cfg)); err != nil {
		t.Fatalf("Validate(DefaultConfig()) = %v", err)
	}
	if !slices.Equal(cfg.Bypass, unrouted.Prefixes()) || !slices.Equal(cfg.Include, unrouted.NAT64()) {
		t.Errorf("DefaultConfig() bypasses %v and includes %v, want unrouted.Prefixes and unrouted.NAT64", cfg.Bypass, cfg.Include)
	}
	private := netip.MustParseAddr("10.1.2.3")
	if !slices.ContainsFunc(CaptureRoutes(cfg), func(p netip.Prefix) bool { return p.Contains(private) }) {
		t.Errorf("CaptureRoutes(DefaultConfig()) leaves %v, a private address the default route would take, uncaptured", private)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	if slices.ContainsFunc(CaptureRoutes(cfg), func(p netip.Prefix) bool { return p.Contains(loopback) }) {
		t.Errorf("CaptureRoutes(DefaultConfig()) captures %v", loopback)
	}
	nat64 := netip.MustParseAddr("64:ff9b::c000:201")
	if !slices.ContainsFunc(CaptureRoutes(cfg), func(p netip.Prefix) bool { return p.Contains(nat64) }) {
		t.Errorf("CaptureRoutes(DefaultConfig()) leaves %v, an IPv4 host behind NAT64, uncaptured", nat64)
	}
}
