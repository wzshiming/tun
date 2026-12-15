package netconf

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPeerRuleArgsLetTCPInFromEachPeerToItsAddress(t *testing.T) {
	got := peerRuleArgs("tun", []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")})
	want := []string{"advfirewall", "firewall", "add", "rule", "name=tun tun: TCP from the peer", "dir=in", "action=allow", "protocol=TCP",
		"localip=198.18.0.1,fd00:6a77:7761::1", "remoteip=198.18.0.2,fd00:6a77:7761::2"}
	if !slices.Equal(got, want) {
		t.Errorf("peerRuleArgs = %q, want %q", got, want)
	}
	if got := peerRuleArgs("tun", []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32")}); got != nil {
		t.Errorf("peerRuleArgs of an address without a peer = %q, want nil", got)
	}
}
