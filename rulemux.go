package tun

import "github.com/wzshiming/netflow/rule"

// RuleMux is a flow multiplexer by the rule that captured the flow. It dispatches each flow by the Name of that rule, as RuleName returns it, to the handler of that name, and rejects a flow whose name has no handler, unless the pattern "" has one.
//
//	office, _ := tun.ParseRule("office=tcp->10.0.0.0/8")
//	tcp, _ := tun.ParseRule("tcp")
//	var mux tun.RuleMux
//	mux.Handle("office", officeProxy)
//	mux.Handle("", direct)
//	err := tun.Serve(ctx, dev, &mux, tun.Options{Rules: []tun.Rule{office, tcp}})
//
// A pattern is the Name of a rule, such as "office" for the rule office=tcp->10.0.0.0/8, or "" for any flow: those of the rules without a name, and those of a name no other pattern has.
//
// RuleMux is a netflow.Handler, so one can serve a pattern of a netflow.ServeMux or of a netflow.DomainMux, and they a pattern of a RuleMux, to dispatch the flows of a rule by their network, destination or domain.
//
// The zero value is a RuleMux with no patterns, which rejects every flow, ready to use. A RuleMux must not be copied after first use.
type RuleMux = rule.Mux
