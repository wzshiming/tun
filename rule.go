package tun

import "github.com/wzshiming/netflow/rule"

// Decide returns what Serve does with t by the rules of o and the sets they name: rule.Capture for every TCP and UDP flow when o has no Rules, the Action of the first rule that matches t otherwise, rule.Pass when none does.
// A rule of a Protocol or of Domains matches what t has of them, see rule.Traffic: t without them matches none of its protocol or its domains.
func (o Options) Decide(t rule.Traffic) rule.Action {
	if len(o.Rules) == 0 {
		return rule.Capture
	}
	return rule.Decide(o.Rules, o.Sets, t)
}
