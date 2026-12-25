// Package peer picks the peer of a TUN's address: another address of its subnet, which the TUN routes, for the mixed and system stacks to rewrite the system's TCP to and from.
package peer

import "net/netip"

// Of returns an address of the subnet of p other than its own, the one after it or else the one before, that is neither the subnet's network address nor its IPv4 broadcast address; or the zero Addr if there is none.
func Of(p netip.Prefix) netip.Addr {
	subnet := p.Masked()
	usable := func(addr netip.Addr) bool {
		if !addr.IsValid() || !subnet.Contains(addr) {
			return false
		}
		// A /31 has neither a network nor a broadcast address.
		if addr.Is4() && subnet.Bits() < 31 {
			return addr != subnet.Addr() && subnet.Contains(addr.Next())
		}
		return true
	}
	if next := p.Addr().Next(); usable(next) {
		return next
	}
	if prev := p.Addr().Prev(); usable(prev) {
		return prev
	}
	return netip.Addr{}
}
