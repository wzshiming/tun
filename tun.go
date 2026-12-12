// Package tun captures a machine's IP traffic into a TUN device, configured with the routes that take it there, and hands every TCP connection, UDP flow and ICMP echo session to a netflow.Handler as the flows of package github.com/wzshiming/netflow.
//
// Open opens and configures the device, which needs administrator privileges, and Serve serves its flows.
// Package github.com/wzshiming/tun/elevated opens it from a process without them, prompting for them.
// A netflow.ServeMux dispatches the flows by network and destination to the handlers of its packages handler/tcp, handler/udp, handler/dns and handler/icmp, or to handlers of the caller.
// The connections a handler opens have to stay off the TUN: package bypass opens them.
package tun

import (
	"context"
	"net/netip"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
	"github.com/wzshiming/tun/internal/unrouted"

	"github.com/wzshiming/tun/internal/engine"
	"github.com/wzshiming/tun/internal/stack"
)

// ErrNotElevated is the error of Open and Clean in a process without administrator privileges, which they need and do not prompt for:
// the Open and Clean of package github.com/wzshiming/tun/elevated do.
var ErrNotElevated = engine.ErrNotElevated

// ErrUnsupported reports a platform without TUN support.
var ErrUnsupported = engine.ErrUnsupported

// Config describes the TUN to open.
type Config struct {
	// Name names the interface, "tun" when empty. macOS ignores it and picks a utunN; Linux appends "%d" unless Name holds one, for the kernel to fill in;
	// Windows names the Wintun adapter and its tunnel type with it and derives the adapter's GUID from it.
	Name string `json:"name"`
	// Addresses are the TUN's own addresses with their subnets: one or two, at most one per family.
	Addresses []netip.Prefix `json:"addresses"`
	// MTU is the TUN's MTU, 1280 to 65535.
	MTU int `json:"mtu"`
	// Bypass lists the destinations left to the existing routes.
	// Nothing else is: a caller that wants loopback, link-local or multicast destinations off the TUN lists them here.
	// DefaultConfig().Bypass holds the blocks such a caller would list: 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3, ::/8, fe80::/10 and ff00::/8.
	// On Linux, where the capture takes only what the main table's default would route, main's narrower routes, such as a LAN's or a VPN's, keep their destinations too.
	Bypass []netip.Prefix `json:"bypass,omitempty"`
	// Include lists the destinations within Bypass that are captured all the same, such as the NAT64 prefixes 64:ff9b::/96 and 64:ff9b:1::/48 within ::/8.
	// A destination outside Bypass is captured whether listed or not.
	Include []netip.Prefix `json:"include,omitempty"`
	// Table is the routing table of Linux the capture routes go to, 0 for 7632238 (0x74756e); 252 to 255, the system's tables, are not allowed. Elsewhere it is ignored.
	// Every TUN of a table shares the policy rules that send traffic to it, so a TUN beside another program that uses the default, or beside another TUN that must not share them, takes a table of its own.
	Table int `json:"table,omitempty"`
	// RulePriority is the priority of the policy rule of Linux that lets main's routes narrower than a default decide first, 0 for 32761, 1 to 32764 otherwise;
	// the rules that send traffic to Table take the priority after it, and both come before main's rule at 32766. Elsewhere it is ignored.
	// A TUN with a Table of its own wants a RulePriority of its own too: the rule at RulePriority names no table, and Clean or the closing of a TUN removes it once Table holds no other route.
	RulePriority int `json:"rulePriority,omitempty"`
	// RingCapacity is the size in bytes of each of the two rings of the Wintun session on Windows, which hold the packets not yet read in either direction:
	// a power of two from 128 KiB to 64 MiB, or 0 for 8 MiB. A larger ring rides out longer stalls of the reader at a high rate, a smaller one costs less memory. Elsewhere it is ignored.
	RingCapacity int `json:"ringCapacity,omitempty"`
	// GUID is the GUID of the Wintun adapter on Windows, such as "6ba7b810-9dad-11d1-80b4-00c04fd430c8", in braces or not; empty derives it from Name.
	// Windows keeps a network profile per GUID: a program that must not share the adapters of another program using this package, of the same Name, or that must keep the profile of an adapter it made before, gives its own.
	// An adapter of Name that is there already is reused whatever its GUID. Elsewhere it is ignored.
	GUID string `json:"guid,omitempty"`
}

// DefaultConfig returns the Config of a TUN named "tun" with the addresses 198.18.0.1/30, of the benchmarking range of RFC 2544, and fd00:6a77:7761::1/64, a unique local address, an MTU of 1500,
// and Bypass and Include set to the blocks no route reaches and the NAT64 prefixes within them: loopback, link-local and multicast destinations are left alone, and NAT64 is captured.
// Private and other reserved networks are not bypassed: the TUN takes destinations through routes, and a narrower route, a LAN's or a VPN's, keeps its own by longest prefix match,
// while one reached only through the default route, such as a private network behind the gateway, goes through the TUN with the rest.
// The device's own subnets stay reachable through the device whatever Bypass holds.
// Each call returns lists of its own, the caller is free to change them.
func DefaultConfig() Config {
	return Config{
		Name:      "tun",
		Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")},
		MTU:       1500,
		Bypass:    unrouted.Prefixes(),
		Include:   unrouted.NAT64(),
	}
}

// CaptureRoutes returns the destinations Open captures, as prefixes sorted with IPv4 first: each family with an address, less Bypass but for Include, and less the subnets of Addresses.
func CaptureRoutes(cfg Config) []netip.Prefix {
	return engine.CaptureRoutes(engine.Config(cfg))
}

// Device is an open, configured TUN.
type Device struct {
	wgtun.Device
	// Interface is the TUN's interface name.
	Interface string
	// Warnings describe the configuration that failed without failing Open.
	Warnings []string
}

// Open opens the TUN that cfg describes and routes the destinations of CaptureRoutes into it.
// It needs administrator privileges, root or an elevated process on Windows, and returns ErrNotElevated without them.
// Closing the Device, or Serve, removes the TUN and its routes.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	d, err := engine.Open(ctx, engine.Config(cfg))
	if err != nil {
		return nil, err
	}
	return &Device{Device: d.Device, Interface: d.Interface, Warnings: d.Warnings}, nil
}

// Clean removes what a TUN of cfg left behind when its process was killed before it could undo it: on Linux the policy rules of cfg that no TUN uses any more, which needs administrator privileges, and returns ErrNotElevated without them;
// elsewhere nothing, so Clean only checks cfg.
//
// Most of what Open configures lives as long as the TUN's descriptor: the system removes the interface with its addresses and routes once the last process holding it, the helper or this one, exits, however it exits.
// What a killed run leaves is the policy rules of Linux, which belong to no interface, and they do no harm meanwhile: they send lookups to the TUN's own table, which is empty once its routes are gone, and the lookup goes on to main.
// Clean is therefore tidying, not recovery; a crashed run leaves the traffic of the machine flowing as it did before Open.
func Clean(ctx context.Context, cfg Config) error {
	return engine.Clean(ctx, engine.Config(cfg))
}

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
	// Logger reports what Serve does to a flow on its own, a TCP flow it rejects as left unanswered or a session it ends for one more, and what fails;
	// a *log.Logger is one, and nil, a nil *log.Logger included, logs with log.Default, as netflow's do.
	Logger flowlog.Logger
}

// Serve terminates the IP packets of d in a gVisor netstack and hands each TCP connection, UDP flow and ICMP echo session it captures to handler until ctx ends or reading d fails, and always closes d.
// A nil handler refuses every flow: TCP with a reset, UDP with ICMP port unreachable, ICMP echo with silence.
// Before returning it closes the conns still accepted and waits for every ServeFlow to return.
func Serve(ctx context.Context, d *Device, handler netflow.Handler, opts Options) error {
	return stack.Serve(ctx, d.Device, handler, stack.Options(opts))
}
