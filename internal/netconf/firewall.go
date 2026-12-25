package netconf

import (
	"net/netip"
	"strings"

	"github.com/wzshiming/tun/internal/peer"
)

// peerRuleName names the Windows firewall rule of the TUN name, which lets the TCP of the mixed and system stacks reach the system.
func peerRuleName(name string) string { return "tun " + name + ": TCP from the peer" }

// peerRuleArgs returns the netsh arguments that add the firewall rule of the TUN name with addresses: inbound TCP from the peer of each address, which package peer picks, to the address.
// The mixed and system stacks rewrite each TCP connection they hand the system into one from the peer, which the firewall of Windows blocks otherwise, the TUN's network being public.
// It returns nil when no address has a peer.
func peerRuleArgs(name string, addresses []netip.Prefix) []string {
	var local, remote []string
	for _, a := range addresses {
		if p := peer.Of(a); p.IsValid() {
			local, remote = append(local, a.Addr().String()), append(remote, p.String())
		}
	}
	if len(local) == 0 {
		return nil
	}
	return []string{"advfirewall", "firewall", "add", "rule", "name=" + peerRuleName(name), "dir=in", "action=allow", "protocol=TCP",
		"localip=" + strings.Join(local, ","), "remoteip=" + strings.Join(remote, ",")}
}
