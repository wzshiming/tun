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
// A rule takes the networks of its Destinations and of its Sets, or every destination when it has none, or Domains, which may be at any address. A rule that lets through all the traffic to its destinations, whatever its network, ports, sources, protocol and domain, as "pass->@reserved" does, keeps them from the routes of the rules after it;
// one that lets through part of it, as "pass:udp->67..68" does, keeps nothing, Serve lets that traffic through. The traffic no rule matches is let through, so no rule routes it.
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
			passed = passed.Union(dsts)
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
