package engine

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/wzshiming/tun/internal/netconf"
)

func TestCleanRejectsAConfigOpenRejects(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("198.18.0.5/30")}
	_, openErr := OpenElevated(t.Context(), cfg, ttStart)
	if openErr == nil {
		t.Fatal("Open of two IPv4 addresses = nil, want the error Clean is to share")
	}
	if err := CleanElevated(t.Context(), cfg, ttStart); err == nil || err.Error() != openErr.Error() {
		t.Errorf("Clean of two IPv4 addresses = %v, want Open's %q", err, openErr)
	}
	if err := CleanElevated(t.Context(), netconf.Config{}, ttStart); err == nil || !strings.HasPrefix(err.Error(), "tun:") {
		t.Errorf("Clean of an empty config = %v, want an error of tun", err)
	}
}
