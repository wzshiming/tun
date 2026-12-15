package tun

import (
	"net/netip"
	"testing"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// prefixSet returns the set of the prefixes written in s.
func prefixSet(s ...string) netset.Prefixes {
	var set netset.Prefixes
	for _, p := range s {
		set = set.Union(netset.PrefixesOf(netip.MustParsePrefix(p)))
	}
	return set
}

// TestRoutesOfRules checks the destinations the routes take for rules, see ruleRoutes.
func TestRoutesOfRules(t *testing.T) {
	var wideReserved netset.Prefixes
	for _, p := range rule.ReservedPrefixes() {
		if wide(p) {
			wideReserved = wideReserved.Union(netset.PrefixesOf(p))
		}
	}
	for _, test := range []struct {
		name  string
		rules []string
		sets  rule.Sets
		want  netset.Prefixes
	}{
		{"every destination", []string{"tcp"}, nil, everywhere},
		{"ports and sources route every destination", []string{"udp->53<-10.0.0.0/8:5353"}, nil, everywhere},
		{"the destinations of the capture and reject rules", []string{"office=tcp->10.1.0.0/16", "reject:udp->[2001:db8::/32]:443"}, nil, prefixSet("10.1.0.0/16", "2001:db8::/32")},
		{"a set", []string{"tcp->@office"}, rule.Sets{"office": {netip.MustParsePrefix("192.0.2.0/24")}}, prefixSet("192.0.2.0/24")},
		{"a set the sets have not", []string{"tcp->@office"}, nil, netset.Prefixes{}},
		{"the wide reserved blocks a rule lets through", []string{"pass->@reserved", "reject:quic", "tcp", "udp"}, nil, everywhere.Difference(wideReserved)},
		{"narrow destinations a rule lets through stay routed", []string{"pass->10.0.0.0/16,192.0.2.0/24,198.51.100.7,2001:db8::/48,2001:db8:1::/49,2001:db8:2::1", "tcp"}, nil, everywhere.Difference(prefixSet("10.0.0.0/16", "2001:db8::/48"))},
		{"narrow destinations of a set stay routed", []string{"pass->@bypass", "tcp"}, rule.Sets{"bypass": {netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("203.0.113.9/32")}}, everywhere.Difference(prefixSet("172.16.0.0/12"))},
		{"what is let through after it is routed", []string{"tcp->10.1.0.0/16", "pass->10.0.0.0/8", "tcp"}, nil, everywhere.Difference(prefixSet("10.0.0.0/8")).Union(prefixSet("10.1.0.0/16"))},
		{"a pass rule of part of the traffic keeps nothing", []string{"pass:udp->10.0.0.0/8", "pass->10.0.0.0/8:443", "pass:ssh->10.0.0.0/8", "pass->10.0.0.0/8<-192.168.0.0/16", "pass->example.com", "tcp"}, nil, everywhere},
		{"domains route every destination", []string{"reject:tls->*.ads.example:443"}, nil, everywhere},
		{"local routes nothing", []string{"tcp->@local:8080"}, nil, netset.Prefixes{}},
		{"pass rules alone route nothing", []string{"pass->@reserved"}, nil, netset.Prefixes{}},
	} {
		var rules []rule.Rule
		for _, text := range test.rules {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatalf("%s: rule.Parse(%q): %v", test.name, text, err)
			}
			rules = append(rules, r)
		}
		if got := ruleRoutes(rules, test.sets); !got.Equal(test.want) {
			t.Errorf("%s: ruleRoutes(%q) = %v, want %v", test.name, test.rules, got, test.want)
		}
	}
}
