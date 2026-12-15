package tun

import (
	"net/netip"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// everywhere are the addresses of both families.
var everywhere = netset.PrefixesOf(netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))

// ruleRoutes returns the destinations the routes of a TUN take for rules, the sets they name those of sets: those a rule that captures or rejects may match, but those an earlier rule lets through whatever the traffic to them is. Serve decides then the flows the routes take, by what else the rules match: their network, ports, sources, protocol and domain.
//
// A rule takes the networks of its Destinations and of its Sets, or every destination when it has none, or Domains, which may be at any address. A rule that lets through all the traffic to its destinations, whatever its network, ports, sources, protocol and domain, as "pass->@reserved" does, keeps those of them that are wide, see wide, from the routes of the rules after it;
// a narrow one, a single address of no_proxy for one, stays routed, as the hole it would cut takes a route for each bit of its prefix: Serve lets its traffic through, as it does that of a rule that lets through part of the traffic to its destinations, as "pass:udp->67..68" does, which keeps nothing. The traffic no rule matches is let through, so no rule routes it.
// The addresses of the machine, which Local matches, are routed by no route: Local adds nothing. A set sets does not have adds nothing either, as it matches nothing in rule.Decide.
func ruleRoutes(rules []rule.Rule, sets rule.Sets) netset.Prefixes {
	var routed, passed netset.Prefixes
	for _, r := range rules {
		var dsts netset.Prefixes
		if r.AnyDestination() || len(r.Domains) != 0 {
			dsts = everywhere
		} else {
			for _, p := range destinations(r, sets) {
				if p, ok := netset.UnmapPrefix(p); ok {
					dsts = dsts.Union(netset.PrefixesOf(p))
				}
			}
		}
		switch {
		case r.Action.Captures():
			routed = routed.Union(dsts.Difference(passed))
		case passesAll(r):
			for _, p := range dsts.Prefixes() {
				if wide(p) {
					passed = passed.Union(netset.PrefixesOf(p))
				}
			}
		}
	}
	return routed
}

// destinations returns the Destinations of r with the networks of its Sets, those of sets and rule.Reserved, leaving out a set sets does not have.
func destinations(r rule.Rule, sets rule.Sets) []netip.Prefix {
	dsts := r.Destinations
	for _, name := range r.Sets {
		if name == rule.Reserved {
			dsts = append(dsts[:len(dsts):len(dsts)], rule.ReservedPrefixes()...)
			continue
		}
		dsts = append(dsts[:len(dsts):len(dsts)], sets[name]...)
	}
	return dsts
}

// passesAll reports whether r lets through all the traffic to its destinations, which ruleRoutes leaves to the routes of the system: it lets traffic through and matches it by its destinations alone.
func passesAll(r rule.Rule) bool {
	return r.Action == rule.Pass && r.Network == rule.AnyNetwork && r.Protocol == rule.AnyProtocol && len(r.Domains) == 0 &&
		len(r.Ports) == 0 && len(r.SourcePorts) == 0 && r.AnySource()
}

// The longest prefixes of IPv4 and of IPv6 that a rule that lets through all the traffic to them keeps from the routes of a TUN, see wide.
const (
	wideBits4 = 16
	wideBits6 = 48
)

// wide reports whether a destination a rule lets through all the traffic to is wide enough to be kept from the routes of a TUN: an IPv4 prefix of at most 16 bits, an IPv6 one of at most 48.
// Keeping a prefix of n bits from routes that take its whole family cuts them into up to n routes, so a narrower one, a single address above all, stays routed and Serve lets its traffic through:
// 10.0.0.0/8, 192.168.0.0/16 and a site's /48 are kept, 192.0.2.0/24 and a single address of no_proxy are not.
// A narrow destination's traffic then goes through the process, which relays it off the TUN through the interface of the default route; one that a narrower route of the system, a LAN's or a VPN's, takes, never reaches the TUN.
func wide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() <= wideBits4
	}
	return p.Bits() <= wideBits6
}
