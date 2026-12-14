package tun

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// Explanation is how a TUN of a Config served with Options splits its traffic between the system and the process: what Open routes into the TUN, and the rules Serve decides the flows the routes take by. See Explain.
type Explanation struct {
	// Routes are the destinations Open routes into the TUN, those of Config.Routes merged; the subnets of the TUN's own addresses are routed into it as well, whatever Routes holds.
	Routes []netip.Prefix
	// Rules tells whether Serve decides by rules: without Options.Rules it hands every flow to the handler, and Process is nil.
	Rules bool
	// Process are the rules Serve still decides the flows the routes take by, in order: the routes take traffic by its destination alone, the rules decide the rest, its network, ports, sources, protocol and domain.
	// The rules that let through all the traffic to their destinations before the first rule that captures or rejects are left out, the destinations of RuleRoutes leave their traffic to the routes of the system; so are the rules after the last that captures or rejects, Serve lets through what no rule matches all the same.
	// Nil when no rule captures or rejects.
	Process []Rule
}

// Explain returns how a TUN of cfg served with opts splits its traffic between the system and the process, without opening anything or needing privileges. It refuses a Config Open would refuse, and rules Serve would.
func Explain(cfg Config, opts Options) (Explanation, error) {
	if err := Validate(cfg); err != nil {
		return Explanation{}, err
	}
	e := Explanation{Routes: netset.PrefixesOf(cfg.Routes...).Prefixes(), Rules: len(opts.Rules) != 0}
	if e.Rules {
		if err := rule.Check(opts.Rules, opts.Sets); err != nil {
			return Explanation{}, fmt.Errorf("tun: %w", err)
		}
		e.Process = processRules(opts.Rules)
	}
	return e, nil
}

// String returns e as text: the routes, then the rules of the process.
func (e Explanation) String() string {
	var b strings.Builder
	b.WriteString("routes:\n")
	if len(e.Routes) == 0 {
		b.WriteString("  (none)\n")
	}
	for _, p := range e.Routes {
		fmt.Fprintf(&b, "  %s\n", p)
	}
	b.WriteString("\nprocess:\n")
	switch {
	case !e.Rules:
		b.WriteString("  (no rules: every flow the routes take goes to the handler)\n")
	case len(e.Process) == 0:
		b.WriteString("  (no rule captures or rejects: every flow the routes take is let through)\n")
	}
	for _, r := range e.Process {
		fmt.Fprintf(&b, "  %s\n", r)
	}
	return b.String()
}

// processRules returns the rules Serve still decides the flows the routes take by, in their order, see Explanation.Process: the routes take the traffic by its destination address alone, see RuleRoutes.
func processRules(rules []Rule) []Rule {
	last := -1
	for i, r := range rules {
		if r.Action.Captures() {
			last = i
		}
	}
	var kept []Rule
	capturing := false
	for _, r := range rules[:last+1] {
		capturing = capturing || r.Action.Captures()
		if !capturing && passesAll(r) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

// passesAll reports whether r lets through all the traffic to its destinations, which rule.Routes of netflow leaves to the routes of the system: it lets traffic through and matches it by its destinations alone.
func passesAll(r Rule) bool {
	return r.Action == ActionPass && r.Network == AnyNetwork && r.Protocol == AnyProtocol && len(r.Domains) == 0 &&
		len(r.Ports) == 0 && len(r.SourcePorts) == 0 && r.AnySource()
}
