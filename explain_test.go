package tun

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/netflow/rule"
)

func parseTestRules(t *testing.T, texts ...string) []rule.Rule {
	t.Helper()
	var rules []rule.Rule
	for _, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatalf("rule.Parse(%q): %v", text, err)
		}
		rules = append(rules, r)
	}
	return rules
}

// TestExplain checks the routes and the rules of the process of a TUN: the routes of the Config merged, and the rules the process decides by.
func TestExplain(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Routes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25"), netip.MustParsePrefix("203.0.113.128/25")}
	opts := Options{Rules: parseTestRules(t, "pass->@reserved", "reject:quic", "web=tcp->1.2.3.0/24:80", "tcp", "pass:udp")}
	e, err := Explain(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}; !slices.Equal(e.Routes, want) {
		t.Errorf("Routes = %v, want %v", e.Routes, want)
	}
	var process []string
	for _, r := range e.Process {
		process = append(process, r.String())
	}
	if want := []string{"pass->@reserved", "reject:quic", "web=tcp->1.2.3.0/24:80", "tcp"}; !e.Rules || !slices.Equal(process, want) {
		t.Errorf("Rules, Process = %v, %q; want true, %q", e.Rules, process, want)
	}
	if text := e.String(); !strings.Contains(text, "routes:\n  203.0.113.0/24\n") || !strings.Contains(text, "\nprocess:\n  pass->@reserved\n  reject:quic\n  web=tcp->1.2.3.0/24:80\n  tcp\n") {
		t.Errorf("String() =\n%s", text)
	}

	e, err = Explain(cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Rules || e.Process != nil || !strings.Contains(e.String(), "every flow the routes take goes to the handler") {
		t.Errorf("Explain without rules = %+v:\n%s", e, e)
	}
}

// TestExplainRefuses checks that Explain refuses a Config Open would refuse, and rules Serve would.
func TestExplainRefuses(t *testing.T) {
	cfg := DefaultConfig()
	if _, err := Explain(cfg, Options{Rules: parseTestRules(t, "tcp->@office")}); err == nil {
		t.Error("Explain of a rule of a set no Sets has succeeded")
	}
	cfg.MTU = 1
	if _, err := Explain(cfg, Options{}); err == nil {
		t.Error("Explain of an MTU of 1 succeeded")
	}
}

// TestProcessRules checks the rules the process decides by: none without a rule that captures or rejects, the rules after the last of them dropped, and the rules that pass all the traffic to wide destinations dropped before the first, the routes leave that traffic out already, while those of a narrow destination, which the routes take, are kept.
func TestProcessRules(t *testing.T) {
	for _, c := range []struct {
		rules []string
		want  []string
	}{
		{nil, nil},
		{[]string{"pass->10.0.0.0/8", "pass:udp"}, nil},
		{[]string{"tcp"}, []string{"tcp"}},
		{[]string{"pass->10.0.0.0/8", "pass:udp", "reject:quic", "pass->@reserved", "tcp", "pass:udp"}, []string{"pass:udp", "reject:quic", "pass->@reserved", "tcp"}},
		{[]string{"pass->10.0.0.0/8:53", "capture"}, []string{"pass->10.0.0.0/8:53", "capture"}},
		{[]string{"pass->10.0.0.0/8", "pass->192.0.2.7", "pass->2001:db8::/32", "pass->2001:db8:1::/64", "tcp"}, []string{"pass->192.0.2.7", "pass->2001:db8:1::/64", "tcp"}},
	} {
		var got []string
		for _, r := range processRules(parseTestRules(t, c.rules...), nil) {
			got = append(got, r.String())
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("processRules(%q) = %q, want %q", c.rules, got, c.want)
		}
	}
}
