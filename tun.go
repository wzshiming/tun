// Package tun captures a machine's IP traffic into a TUN device, configured with the routes that take it there, and hands every TCP connection, UDP flow and ICMP echo session to a netflow.Handler as the flows of package github.com/wzshiming/netflow.
//
// Open opens and configures the device, which needs administrator privileges, and Serve serves its flows.
// Package github.com/wzshiming/tun/elevated opens it from a process without them, prompting for them.
// A netflow.ServeMux dispatches the flows by network and destination to the handlers of its packages handler/tcp, handler/udp, handler/dns and handler/icmp, or to handlers of the caller.
// The connections a handler opens have to stay off the TUN: package bypass opens them.
// Rules of package github.com/wzshiming/netflow/rule, which tproxy takes as well, decide which flows the handler is handed, which are let through to their destination and which are refused, see Options.Rules.
package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/stack"
	"github.com/wzshiming/tun/internal/tunhelper"
	"github.com/wzshiming/tun/internal/unrouted"
)

// ErrNotElevated is the error of Open and Clean in a process without administrator privileges, which they need and do not prompt for:
// the Open and Clean of package github.com/wzshiming/tun/elevated do.
var ErrNotElevated = device.ErrNotElevated

// ErrUnsupported reports a platform without TUN support.
var ErrUnsupported = device.ErrUnsupported

// Config describes the TUN to open.
type Config struct {
	// Name names the interface, "tun" when empty. macOS ignores it and picks a utunN; Linux appends "%d" unless Name holds one, for the kernel to fill in;
	// Windows names the Wintun adapter and its tunnel type with it and derives the adapter's GUID from it.
	Name string `json:"name"`
	// Addresses are the TUN's own addresses with their subnets: at most two, one per family.
	// With none the TUN is only set up, with its MTU, and holds no route: for a TUN whose network something else configures, such as NetworkManager or a container runtime.
	Addresses []netip.Prefix `json:"addresses"`
	// MTU is the TUN's MTU, 1280 to 65535.
	MTU int `json:"mtu"`
	// Routes lists the destinations routed into the TUN, each of a family that has an address; the prefixes may overlap, and Open merges them. Every other destination is left to the existing routes.
	// The sets of package github.com/wzshiming/netflow/netset compute such a list, as DefaultRoutes does the one of DefaultConfig:
	// netset.Families(addresses).Difference(netset.PrefixesOf(exclude...)).Prefixes(). The device's own subnets are routed into it whatever Routes holds.
	// On Linux, where the capture takes only what the main table's default would route, main's narrower routes, such as a LAN's or a VPN's, keep their destinations too.
	Routes []netip.Prefix `json:"routes,omitempty"`
	// Linux holds what only Linux configures; elsewhere it is ignored.
	Linux LinuxConfig `json:"linux,omitzero"`
	// Windows holds what only Windows configures; elsewhere it is ignored.
	Windows WindowsConfig `json:"windows,omitzero"`
}

// LinuxConfig holds what only Linux configures: the routing table the capture routes go to and the policy rules that send traffic there.
type LinuxConfig struct {
	// Table is the routing table the capture routes go to, 0 for 7632238 (0x74756e); 252 to 255, the system's tables, are not allowed.
	// Every TUN of a table shares the policy rules that send traffic to it, so a TUN beside another program that uses the default, or beside another TUN that must not share them, takes a table of its own.
	Table int `json:"table,omitempty"`
	// RulePriority is the priority of the policy rule that lets main's routes narrower than a default decide first, 0 for 32761, 1 to 32764 otherwise;
	// the rules that send traffic to Table take the priority after it, and both come before main's rule at 32766.
	// A TUN with a Table of its own wants a RulePriority of its own too: the rule at RulePriority names no table, and Clean or the closing of a TUN removes it once Table holds no other route.
	RulePriority int `json:"rulePriority,omitempty"`
	// StrictRoutes leaves out the rule at RulePriority, so that the Routes of the TUN take their destinations even where a route of main narrower than a default,
	// such as a LAN's or a VPN's, would: with it, Routes that cover the LAN take the host's own LAN traffic too.
	// The rule of another TUN at a lower priority still lets main's narrower routes decide first, so a TUN with StrictRoutes beside others takes a RulePriority below theirs.
	StrictRoutes bool `json:"strictRoutes,omitempty"`
}

// WindowsConfig holds what only Windows configures: the Wintun adapter.
type WindowsConfig struct {
	// RingCapacity is the size in bytes of each of the two rings of the Wintun session, which hold the packets not yet read in either direction:
	// a power of two from 128 KiB to 64 MiB, or 0 for 8 MiB. A larger ring rides out longer stalls of the reader at a high rate, a smaller one costs less memory.
	RingCapacity int `json:"ringCapacity,omitempty"`
	// GUID is the GUID of the Wintun adapter, such as "6ba7b810-9dad-11d1-80b4-00c04fd430c8", in braces or not; empty derives it from Name.
	// Windows keeps a network profile per GUID: a program that must not share the adapters of another program using this package, of the same Name, or that must keep the profile of an adapter it made before, gives its own.
	// An adapter of Name that is there already is reused whatever its GUID.
	GUID string `json:"guid,omitempty"`
}

// toNetconf returns cfg as package netconf takes it.
func toNetconf(cfg Config) netconf.Config {
	return netconf.Config{
		Name: cfg.Name, Addresses: cfg.Addresses, MTU: cfg.MTU, Routes: cfg.Routes,
		Linux: netconf.LinuxConfig(cfg.Linux), Windows: netconf.WindowsConfig(cfg.Windows),
	}
}

// fromNetconf is the inverse of toNetconf.
func fromNetconf(cfg netconf.Config) Config {
	return Config{
		Name: cfg.Name, Addresses: cfg.Addresses, MTU: cfg.MTU, Routes: cfg.Routes,
		Linux: LinuxConfig(cfg.Linux), Windows: WindowsConfig(cfg.Windows),
	}
}

// DefaultConfig returns the Config of a TUN named "tun" with the addresses 198.18.0.1/30, of the benchmarking range of RFC 2544, and fd00:6a77:7761::1/64, a unique local address, an MTU of 1500,
// and the Routes of DefaultRoutes for those addresses.
// Each call returns lists of its own, the caller is free to change them; one who changes Addresses recomputes Routes, with DefaultRoutes or otherwise.
func DefaultConfig() Config {
	addresses := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")}
	return Config{
		Name:      "tun",
		Addresses: addresses,
		MTU:       1500,
		Routes:    DefaultRoutes(addresses).Prefixes(),
	}
}

// DefaultRoutes returns the set that captures every destination of the families of addresses but those of DefaultExclude, netset.Families(addresses).Difference(DefaultExclude()):
// loopback, link-local and multicast destinations are left alone, and NAT64 is captured.
// Private and other reserved networks are not left out: the TUN takes destinations through routes, and a narrower route, a LAN's or a VPN's, keeps its own by longest prefix match,
// while one reached only through the default route, such as a private network behind the gateway, goes through the TUN with the rest.
func DefaultRoutes(addresses []netip.Prefix) netset.Prefixes {
	return netset.Families(addresses).Difference(DefaultExclude())
}

// RuleRoutes returns the routes of a TUN of addresses that takes the destinations rules decide, the sets they name those of sets: those of DefaultRoutes that the rules route,
// every destination a rule that captures or rejects may match, but the wide ones an earlier rule lets through whatever the traffic to them is, IPv4 prefixes of at most 16 bits and IPv6 ones of at most 48, which stay with the routes of the system, as "pass->@reserved" keeps 10.0.0.0/8 and the other wide reserved blocks.
// A narrower destination such a rule lets through, a single address above all, stays routed, as keeping it out would cut the routes into one for each bit of its prefix: Serve lets its traffic through off the TUN, through the interface of the default route.
// Serve with the same Options.Rules decides then the flows the routes take, by what else the rules match: their network, ports, sources, protocol and domain.
// Without rules it is DefaultRoutes, as Serve hands every flow to the handler without them.
func RuleRoutes(addresses []netip.Prefix, rules []rule.Rule, sets rule.Sets) netset.Prefixes {
	routes := DefaultRoutes(addresses)
	if len(rules) == 0 {
		return routes
	}
	return routes.Intersection(ruleRoutes(rules, sets))
}

// DefaultExclude returns the set of the destinations no route reaches: 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3, ::/8, fe80::/10 and ff00::/8,
// less the NAT64 prefixes 64:ff9b::/96 and 64:ff9b:1::/48 within ::/8, through which an IPv6-only network reaches the IPv4 Internet.
func DefaultExclude() netset.Prefixes {
	return netset.PrefixesOf(unrouted.Prefixes()...).Difference(netset.PrefixesOf(unrouted.NAT64()...))
}

// Validate reports what of cfg Open would refuse, such as a route of a family without an address, without opening anything.
func Validate(cfg Config) error {
	return netconf.Validate(toNetconf(cfg))
}

// Device is an open, configured TUN.
type Device struct {
	wgtun.Device
	// Interface is the TUN's interface name.
	Interface string
	// Warnings describe the configuration that failed without failing Open.
	Warnings []string

	dev *device.Device
}

// Unwrap returns the device Device wraps, which Serve looks through for the queues of a Linux TUN past its first, which it reads too.
func (d *Device) Unwrap() wgtun.Device { return d.Device }

// Routes returns the set of the destinations the TUN captures: the routes it holds, those of Config().Routes, less the subnets of its addresses, which the device keeps for itself.
// The connections a handler opens to them have to stay off the TUN: the Dialer and ListenConfig of package bypass, given the method value d.Routes, keep them off, following Reconfigure.
func (d *Device) Routes() netset.Prefixes {
	if d.dev == nil {
		return netset.Prefixes{}
	}
	return d.dev.Routes()
}

// Config returns the Config the TUN holds: the one it was opened with, but for its Addresses, MTU and Routes, which are those it holds now.
// Its Routes are in their simplest form, less any that is exactly the subnet of an address; a family whose configuration only warned holds none of its addresses or routes.
// Reconfigure takes it changed; the zero Config for a Device that Open did not return.
func (d *Device) Config() Config {
	if d.dev == nil {
		return Config{}
	}
	return fromNetconf(d.dev.Config())
}

// Reconfigure changes the Addresses, MTU and Routes of the open TUN to those of cfg, whose other fields have to be those of Config: the TUN keeps its name and platform settings.
// It goes about it so that what both configurations route stays in the TUN throughout: it sets the MTU, adds the new addresses, routes and rules, and then deletes the old ones.
// Like Open, it fails, keeping what it changed so far, which Config reports, unless only an IPv6 step fails while IPv4 is configured, which it returns as a warning, leaving IPv6 out.
// The MTU of the Device follows, and Serve with it.
// A device of package elevated has its helper make the change; when the helper does not answer within ctx, Config keeps reporting what the TUN held before,
// and the Linux and macOS helper takes no change any more.
func (d *Device) Reconfigure(ctx context.Context, cfg Config) (warnings []string, err error) {
	if d.dev == nil {
		return nil, errors.New("tun: the device was not opened by Open")
	}
	return d.dev.Reconfigure(ctx, toNetconf(cfg))
}

// fromDevice returns d as package tun exposes it.
func fromDevice(d *device.Device) *Device {
	return &Device{Device: d.Device, Interface: d.Interface, Warnings: d.Warnings, dev: d}
}

// Open opens the TUN that cfg describes and routes the destinations of its Routes into it.
// It needs administrator privileges, root or an elevated process on Windows, and returns ErrNotElevated without them.
// Closing the Device, or Serve, removes the TUN and its routes.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	open := device.Open
	// The Open of package elevated gives ctx how to launch a helper, which opens the TUN when the process does not have the privileges.
	if start := privileged.StartOf(ctx); start != nil {
		open = func(ctx context.Context, cfg netconf.Config) (*device.Device, error) {
			return tunhelper.Open(ctx, cfg, start)
		}
	}
	d, err := open(ctx, toNetconf(cfg))
	if err != nil {
		return nil, err
	}
	return fromDevice(d), nil
}

// Clean removes what a TUN of cfg left behind when its process was killed before it could undo it: on Linux the policy rules of cfg that no TUN uses any more, which needs administrator privileges, and returns ErrNotElevated without them;
// elsewhere nothing, so Clean only checks cfg.
//
// Most of what Open configures lives as long as the TUN's descriptor: the system removes the interface with its addresses and routes once the last process holding it, the helper or this one, exits, however it exits.
// What a killed run leaves is the policy rules of Linux, which belong to no interface, and they do no harm meanwhile: they send lookups to the TUN's own table, which is empty once its routes are gone, and the lookup goes on to main.
// Clean is therefore tidying, not recovery; a crashed run leaves the traffic of the machine flowing as it did before Open.
func Clean(ctx context.Context, cfg Config) error {
	// The Clean of package elevated gives ctx how to launch a helper, as its Open does.
	if start := privileged.StartOf(ctx); start != nil {
		return tunhelper.Clean(ctx, toNetconf(cfg), start)
	}
	return device.Clean(ctx, toNetconf(cfg))
}

// Stack chooses what terminates the TCP connections of Serve.
type Stack = stack.Stack

const (
	// StackGVisor terminates every flow, TCP, UDP and ICMP, in a gVisor netstack.
	StackGVisor = stack.StackGVisor
	// StackMixed hands each TCP connection to the TCP of the system and terminates UDP and ICMP in the gVisor netstack.
	// The TCP of the system is faster, and its conns are those of package net, with the system's congestion control, buffers and offloads.
	//
	// Serve listens on the device's address of each family whose subnet holds another address, the peer: the one after the device's, or else the one before.
	// Each connection a client opens is rewritten into one from the peer, at a port of its own, to that listener, and the system's segments back; the device routes the peer, so they come back through it.
	// The SYN waits until the handler answers the flow: accepting it passes the SYN on to the system, refusing it answers the client as StackGVisor does.
	// A family whose subnet holds no other address, a /32 or a /128, or whose address the system's TCP cannot listen on, as IPv6 on a host without it, is left to gVisor, as is IPv6 TCP behind an extension header;
	// an IPv4 fragment of TCP is dropped. Serve fails when no family is left to the system.
	// The port of a connection stays taken for two minutes once its flow is over, so a family serves at most 64512 connections opened within two minutes.
	// Serve keeps the addresses it started with: Reconfigure changing them leaves the TCP of the new ones unserved.
	// On Windows, Open adds a firewall rule that lets TCP in from the peer of each address to the address, which closing the Device removes, and Reconfigure follows.
	StackMixed = stack.StackMixed
)

// Options tunes Serve.
type Options struct {
	// MTU is the link MTU of the stack; 0 takes the device's.
	MTU int
	// AnswerTimeout is how long a handler may leave a TCP flow neither accepted nor rejected before Serve rejects it and ends its ctx; 0 means 30s.
	AnswerTimeout time.Duration
	// KeepAliveIdle is how long the client of an accepted TCP conn may stay silent before Serve sends it keepalive probes; 0 means 60s.
	KeepAliveIdle time.Duration
	// KeepAliveInterval is the time between those probes; once gVisor's default of 9 in a row go unanswered, a Read blocked on the conn fails; 0 means 15s.
	KeepAliveInterval time.Duration
	// MaxICMPSessions is how many ICMP echo sessions may be live at once, with the limit of MaxUDPSessions and its way of ending the idlest; 0 means 1024, a negative value no limit.
	MaxICMPSessions int
	// MaxUDPSessions is how many UDP sessions may be live at once; a client endpoint starting one more ends the session whose last datagram, either way, is the oldest.
	// 0 means 4096, a negative value no limit.
	MaxUDPSessions int
	// SessionQueueLen is how many datagrams a UDP or ICMP echo session holds for its handler; a datagram arriving at a full queue is dropped. 0 means 128.
	SessionQueueLen int
	// MaxTCPHandshakes is how many TCP connections may await their handler's answer at once; the SYN of one more is dropped. 0 means 2048.
	MaxTCPHandshakes int
	// LinkQueueLen is how many packets the stack holds for the device to write; a packet beyond it is dropped. 0 means 1024.
	LinkQueueLen int
	// Stack chooses what terminates the TCP connections: StackGVisor, which the empty Stack means, or StackMixed.
	Stack Stack
	// Addresses are the device's own addresses with their subnets, which StackMixed needs; nil takes those the *Device of Open holds when Serve starts.
	Addresses []netip.Prefix
	// Local reports whether an address is one of the device's own: Serve writes a packet it reads to one back to the device, for the machine to take,
	// as macOS, which routes the address of a point-to-point interface through the interface, sends what the machine sends to its own address into the TUN.
	// nil takes the addresses the *Device of Open holds, following Reconfigure, and on another device the packets that go from an address to that same address.
	Local func(netip.Addr) bool
	// Rules decide what becomes of the TCP and UDP flows; without them every flow is handed to the handler, see Decide.
	// They are the rules of package rule of netflow, which rule.Parse reads from their text, and are evaluated in their order, the first rule that matches the flow decides with its Action: rule.Capture hands it to the handler, with a ctx that carries the Name of the rule, see rule.NameOf, which rule.Mux dispatches by,
	// rule.Pass relays it to its destination off the TUN with Direct, and rule.Reject refuses it: Serve resets a TCP connection, which tells the client at once, and drops the datagrams of a UDP flow, which an unconnected socket would not learn of from an ICMP port unreachable message anyway. The flows no rule matches are let through as well.
	// A flow whose rule depends on its protocol or its domain is accepted and read first, within SniffTimeout, before the rules decide it. The source of a flow is the address its client sent from, which is usually an address of the TUN itself.
	// The ICMP echo sessions are no traffic of a rule: they are handed to the handler whatever the rules.
	// Serve fails on rules rule.Parse would not read, a rule that is never reached because an earlier rule matches all of its traffic, tcp->443 after tcp for one, a set Sets has not, or rules that neither capture nor reject anything.
	//
	// The rules decide the flows the routes of the TUN take, and nothing else: a destination no route takes into the TUN never reaches them. RuleRoutes returns the routes of the destinations the rules decide, which leave what they let through to the routes of the system.
	Rules []rule.Rule
	// Sets are the sets of networks the Rules name, as "tcp->@office" names the set office, see rule.Sets.
	Sets rule.Sets
	// SniffTimeout is how long a flow whose rule depends on its protocol or its domain waits for its client to send what tells them, see rule.Parse; 0 means 300ms.
	// A protocol whose server speaks first, such as SMTP, waits that long before it is served.
	SniffTimeout time.Duration
	// Matcher, if not nil, decides the TCP and UDP flows in place of Rules and Sets, which are then to be empty: Serve calls it for each flow, so that the rules can change while it serves, as a program that takes them from its own configuration has them do.
	// It returns the rules of the moment, which rule.NewMatcher makes of rules rule.Check accepts, or nil to hand every flow to the handler; Direct, SniffTimeout and the actions of the rules are as for Rules.
	// It must be safe for concurrent use; an atomic.Pointer[rule.Matcher] whose Load it is serves. Decide, Explain and RuleRoutes know only Rules: a program that changes the rules routes the TUN by them itself.
	Matcher func() *rule.Matcher
	// Direct serves the flows the Rules let through, relaying them to their destination; it has to keep the conns it opens off the TUN.
	// nil relays them with the Dialer and ListenConfig of package bypass for the *Device of Open, which follow its Routes; a device that Open did not return, with Rules or a Matcher, needs one.
	Direct netflow.Handler
	// Logger reports what Serve does to a flow on its own, a TCP flow it rejects as left unanswered or a session it ends for one more, and what fails;
	// a *log.Logger is one, and nil, a nil *log.Logger included, logs with log.Default, as netflow's do.
	Logger flowlog.Logger
}

// Serve terminates the IP packets of d in a gVisor netstack and hands each TCP connection, UDP flow and ICMP echo session it captures to handler until ctx ends or reading d fails, and always closes d.
// With Options.Rules, the rules decide which TCP connections and UDP flows handler is handed, which are let through to their destination and which are refused, see Options.Rules.
// A nil handler refuses every flow: TCP with a reset, UDP with ICMP port unreachable, ICMP echo with silence.
// Before returning it closes the conns still accepted and waits for every ServeFlow to return.
//
// d is any TUN of wireguard-go's package tun: the *Device of Open is one, and so is a TUN that something else opened and routes to,
// such as the descriptor of Android's VpnService or of a network namespace, which wireguard-go's CreateUnmonitoredTUNFromFD takes.
func Serve(ctx context.Context, d wgtun.Device, handler netflow.Handler, opts Options) error {
	dev, isDevice := d.(*Device)
	if opts.Stack == StackMixed && opts.Addresses == nil && isDevice {
		opts.Addresses = dev.Config().Addresses
	}
	if len(opts.Rules) != 0 || opts.Matcher != nil {
		if opts.Matcher != nil && (len(opts.Rules) != 0 || len(opts.Sets) != 0) {
			d.Close()
			return errors.New("tun: Options.Matcher decides in place of Options.Rules and Options.Sets, which are to be empty with it")
		}
		direct := opts.Direct
		if direct == nil {
			if !isDevice {
				d.Close()
				return errors.New("tun: Options.Direct is needed to let the flows of the rules through on a device that Open did not return")
			}
			direct = directHandler(dev.Routes)
		}
		matcher := opts.Matcher
		if matcher == nil {
			if err := rule.Check(opts.Rules, opts.Sets); err != nil {
				d.Close()
				return fmt.Errorf("tun: %w", err)
			}
			m := rule.NewMatcher(opts.Rules, opts.Sets)
			matcher = func() *rule.Matcher { return m }
		}
		handler = &rule.Handler{Matcher: matcher, Capture: handler, Pass: direct, SniffTimeout: opts.SniffTimeout}
	}
	if opts.Local == nil && isDevice && dev.dev != nil {
		opts.Local = dev.dev.HasAddress
	}
	return stack.Serve(ctx, d, handler, stack.Options{
		MTU: opts.MTU, AnswerTimeout: opts.AnswerTimeout, KeepAliveIdle: opts.KeepAliveIdle, KeepAliveInterval: opts.KeepAliveInterval,
		MaxICMPSessions: opts.MaxICMPSessions, MaxUDPSessions: opts.MaxUDPSessions, SessionQueueLen: opts.SessionQueueLen, MaxTCPHandshakes: opts.MaxTCPHandshakes,
		LinkQueueLen: opts.LinkQueueLen, Stack: opts.Stack, Addresses: opts.Addresses, Logger: opts.Logger, Local: opts.Local,
	})
}

// directHandler returns the handler that relays a flow to its target with the Dialer and ListenConfig of package bypass, which keep off the destinations of routes.
func directHandler(routes func() netset.Prefixes) netflow.Handler {
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: bypass.NewDialer(routes).DialContext})
	mux.Handle("udp", "", &udp.Handler{ListenPacket: bypass.NewListenConfig(routes).ListenPacket})
	return mux
}
