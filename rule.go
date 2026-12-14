package tun

import (
	"context"

	"github.com/wzshiming/netflow/rule"
)

// Network is the network of the traffic a Rule matches: TCP, UDP, or AnyNetwork for both.
type Network = rule.Network

// The networks.
const (
	AnyNetwork = rule.AnyNetwork
	TCP        = rule.TCP
	UDP        = rule.UDP
)

// Action is what a Rule does with the traffic it matches: ActionCapture, ActionPass or ActionReject.
type Action = rule.Action

// The actions.
const (
	// ActionCapture hands the flow to the handler of Serve. It is the zero Action.
	ActionCapture = rule.Capture
	// ActionPass lets the flow reach its destination: Serve relays it there off the TUN, with Options.Direct.
	ActionPass = rule.Pass
	// ActionReject refuses the flow: Serve resets a TCP connection, which tells the client at once, and drops the datagrams of a UDP flow, which an unconnected socket would not learn of from an ICMP port unreachable message anyway.
	ActionReject = rule.Reject
)

// Protocol is the protocol of the traffic a Rule matches, which Serve tells by what the client sends first: one of the protocols, ProtocolUnknown for none of them, or AnyProtocol for every protocol.
type Protocol = rule.Protocol

// The protocols.
const (
	AnyProtocol = rule.AnyProtocol
	// ProtocolTLS is TLS over TCP, as HTTPS is.
	ProtocolTLS = rule.TLS
	// ProtocolHTTP is HTTP/1 over TCP.
	ProtocolHTTP = rule.HTTP
	// ProtocolHTTP2 is HTTP/2 over TCP without TLS.
	ProtocolHTTP2 = rule.HTTP2
	// ProtocolSSH is SSH over TCP.
	ProtocolSSH = rule.SSH
	// ProtocolSOCKS4 is SOCKS4 over TCP.
	ProtocolSOCKS4 = rule.SOCKS4
	// ProtocolSOCKS5 is SOCKS5 over TCP.
	ProtocolSOCKS5 = rule.SOCKS5
	// ProtocolQUIC is QUIC over UDP, as HTTP/3 is.
	ProtocolQUIC = rule.QUIC
	// ProtocolUnknown is the protocol of the traffic of TCP or of UDP that Serve read and told none of the others by: a client that sends what none of them starts with, or nothing within the timeout.
	ProtocolUnknown = rule.Unknown
)

// PortRange is the range of ports from First to Last, both included, from 1 to 65535.
type PortRange = rule.PortRange

// Rule decides what becomes of the TCP connections and UDP flows the TUN captures that it matches: those of Network, and of Protocol, to a destination port of Ports, sent to a destination of Destinations, to a domain of Domains or, with Local, to an address of the machine itself, from a source port of SourcePorts and from a source of Sources.
// Its Action hands the flow to the handler, lets it through or rejects it. The rules of Options are evaluated in order, see Options.Rules.
// ParseRule reads a Rule from its text, which String writes. The rules are those of package github.com/wzshiming/tproxy, written the same way.
type Rule = rule.Rule

// Sets are named sets of networks, which a Rule matches the destinations of by their names among its Sets, as "tcp->@office" does the set office, and the sources of by their names among its SourceSets, as "tcp<-@office" does: the sets of Options.Sets.
// A name is made of lower-case letters, digits, "-" and "_", and starts with a letter, as the Name of a Rule; a rule names a set with "@" before its name, as "@office". A name is none of the words of the rules, pass, capture, reject, tcp, udp, a protocol, local or reserved. Reserved is a set every Sets has, which none can define again; "local" is the word of Rule.Local and no set either.
type Sets = rule.Sets

// Reserved is the name of the set of the blocks of addresses reserved by the IANA, such as 10.0.0.0/8, 127.0.0.0/8, 192.168.0.0/16, fc00::/7 and fe80::/10, which every Sets has.
// The NAT64 prefix 64:ff9b::/96 is not among them: an IPv6-only network reaches the IPv4 Internet through it.
const Reserved = rule.Reserved

// Traffic is the traffic a Rule is matched against, see Rule.Matches and Options.Decide.
type Traffic = rule.Traffic

// ParseRule reads a Rule from its text: the Name of a capture rule and "=", if it has one, then its head, followed by "->" and the destinations of the rule, if it has any, and by "<-" and its sources, if it has any.
//
// The head is made of words, each optional, joined by ":": "pass" for a rule that lets the traffic through, "reject" for one that refuses it, or "capture" for one that hands it to the handler, the default; then the network, "tcp" or "udp", both without it, or the protocol, which names its network as well: "tls", "http", "http2", "ssh", "socks4" and "socks5" of TCP, "quic" of UDP.
// The protocol "unknown" is that of the traffic none of the others tells, of both networks, after the network for one of them, as "tcp:unknown"; it matches the traffic Serve read and found none of the others in.
// The words are in lower case.
//
// The destinations are items separated by ",", which reads "or": networks, domains, ports, or networks and domains with their port.
// A network is written such as "10.0.0.0/8" or "2001:db8::/32", or as an address, such as "192.0.2.1" or "2001:db8::1", or names a set after "@", see Sets, "@reserved" among them for the blocks of addresses reserved by the IANA, or is "@local" for the addresses of the machine itself.
// A port is written such as "443", or as a range of ports such as "8000..8999". A network with its port is written with the port after ":", the network in brackets when it is of IPv6: "192.0.2.1:53", "10.0.0.0/8:8000..8999", "[2001:db8::1]:53", "[2001:db8::/32]:443", "@lan:443".
// The rule matches the traffic to one of its networks, every destination without them, and to one of its ports, every port without them.
// A domain is written in lower case without a trailing dot, such as "example.com", which matches that domain alone, and "*" in it matches any characters, dots included: "*.example.com" matches every domain under example.com, which a rule matches with "example.com,*.example.com".
//
// The protocol and the domain of a flow are found in what its client sends first: the first bytes of a TCP connection tell its protocol, and the domain is the server name of the ClientHello of TLS or of QUIC, or the Host of an HTTP/1 request.
// Serve accepts a flow whose rule depends on them and reads what its client sends first, within Options.SniffTimeout, before it decides by the rules; what they let through is then relayed to its destination, what they reject is reset, or closed for UDP.
//
// The sources are written as the destinations are, of networks and of source ports, "@local" aside. The source of a flow of the TUN is the address its client sent from, which is usually an address of the TUN itself.
//
// For example "tcp" hands every TCP connection to the handler, "udp->53" the DNS queries, "pass->@reserved" lets the traffic to the reserved addresses through, "office=tcp->10.0.0.0/8" hands the connections to 10.0.0.0/8 to the handler, which tells them by the name office, see RuleName, "reject:quic" refuses QUIC, which leaves the browsers to HTTPS over TCP, "reject:tls->*.ads.example:443,ads.example:443" refuses the HTTPS connections to ads.example and to the domains under it, and "pass:ssh" lets SSH through, on every port.
// The text of a rule with destinations or sources has to be quoted in a shell, which reads ">" and "<" as redirections.
func ParseRule(s string) (Rule, error) {
	return rule.Parse(s)
}

// RuleName returns the Name of the rule that captured the flow of ctx, the ctx Serve hands the handler the flow with; empty when the rule has none.
// A handler may serve the flows of its rules each in their own way: those of a rule named office through a proxy of the office, say. rule.Mux of netflow dispatches them so.
func RuleName(ctx context.Context) string {
	return rule.NameOf(ctx)
}

// Decide returns what Serve does with t by the rules of o and the sets they name: ActionCapture for every TCP and UDP flow when o has no Rules, the Action of the first rule that matches t otherwise, ActionPass when none does.
// A rule of a Protocol or of Domains matches what t has of them, see Traffic: t without them matches none of its protocol or its domains.
func (o Options) Decide(t Traffic) Action {
	if len(o.Rules) == 0 {
		return ActionCapture
	}
	return rule.Decide(o.Rules, o.Sets, t)
}
