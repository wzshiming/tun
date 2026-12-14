// Command tun captures the system's traffic into a TUN device, forwards every
// flow directly through the physical interface and logs it.
// It serves a page saying ready over HTTP at port 80, or that of -ready-port, of the address next to each of the device's, by default http://198.18.0.2/ and http://[fd00:6a77:7761::2]/, which answers once the device captures and the flows are served.
// The -rule flags, those of tproxy, decide which flows are relayed by the handler, which are let through directly and which are refused.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/wzshiming/netflow/flags"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/elevated"
)

// addrList is the -addr flag: a list of prefixes, one per value.
type addrList []netip.Prefix

func (p *addrList) String() string {
	s := make([]string, len(*p))
	for i, v := range *p {
		s[i] = v.String()
	}
	return strings.Join(s, ",")
}

func (p *addrList) Set(v string) error {
	prefix, err := netip.ParsePrefix(v)
	if err != nil {
		return err
	}
	*p = append(*p, prefix)
	return nil
}

// settings are what the flags set.
type settings struct {
	tun   tun.Config
	serve tun.Options
	// relay is the handler the flows are served with.
	relay relay.Config
	// clean removes what an earlier run left behind and exits.
	clean bool
	// explain prints how the traffic splits between the routes and the rules of the process and exits, see tun.Explain.
	explain bool
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		os.Exit(elevated.Helper(os.Args[2:]))
	}

	s := settings{tun: tun.DefaultConfig()}
	cfg := &s.tun
	var addrs addrList
	defaultAddrs := addrList(cfg.Addresses)
	routes, excluded := newRouteFlags()
	flag.Var(&addrs, "addr", fmt.Sprintf("TUN address in CIDR form, repeatable (default %s)", (&defaultAddrs).String()))
	flag.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN MTU")
	flag.Var(routes, "route", "destination CIDRs or IPs routed into the TUN, comma-separated and repeatable; any given replace the default, which \"default\" names, and an empty value given alone leaves none; with -rule and without -route and -exclude, the routes are those of the rules")
	flag.Var(excluded, "exclude", "destination CIDRs or IPs within -route left to the existing routes, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.StringVar(&cfg.Name, "name", cfg.Name, "interface name (ignored on macOS)")
	// The flags of what only one system configures are that system's alone.
	if runtime.GOOS == "linux" {
		flag.IntVar(&cfg.Linux.Table, "table", cfg.Linux.Table, "routing table of the capture routes, given -clean too (0 means 7632238)")
		flag.IntVar(&cfg.Linux.RulePriority, "rule-priority", cfg.Linux.RulePriority, "priority of the first policy rule, the others taking the next one, given -clean too (0 means 32761)")
		flag.BoolVar(&cfg.Linux.StrictRoutes, "strict-routes", false, "capture the destinations of -route even where a narrower route of the main table, a LAN's or a VPN's, would take them, given -clean too")
	}
	if runtime.GOOS == "windows" {
		flag.IntVar(&cfg.Windows.RingCapacity, "ring-capacity", cfg.Windows.RingCapacity, "bytes of each Wintun ring, a power of two from 131072 to 67108864 (0 means 8 MiB)")
		flag.StringVar(&cfg.Windows.GUID, "guid", cfg.Windows.GUID, "GUID of the Wintun adapter (default derived from -name)")
	}
	rules := &flags.List[tun.Rule]{Parse: tun.ParseRule}
	flag.Var(rules, "rule", "a rule of what becomes of the TCP and UDP flows the TUN captures, repeatable, as tproxy writes them: [NAME=][capture:|pass:|reject:][tcp|udp|PROTOCOL|tcp:unknown|udp:unknown][->DESTINATIONS][<-SOURCES], "+
		"NAME of a capture rule made of lower-case letters, digits, - and _ starting with a letter, both networks without tcp or udp, "+
		"PROTOCOL one of tls, http, http2, ssh, socks4 and socks5 over TCP, or quic over UDP, told by what the client sends first, or unknown for none of them, "+
		"DESTINATIONS a comma-separated list of networks, domains, ports, or networks and domains with their port: "+
		"a network a CIDR or an IP, @NAME of a set of -set, @reserved for the blocks reserved by the IANA or @local for the addresses of the machine itself, "+
		"a domain such as example.com or *.example.com, the server name of TLS and QUIC or the Host of HTTP, a port a number or a range such as 8000..8999, a network with its port NETWORK:PORT, [NETWORK]:PORT for IPv6, "+
		"SOURCES written as DESTINATIONS, of the networks and the source ports the traffic comes from. A rule with destinations or sources is quoted for the shell, which reads > and < as redirections. "+
		"The rules are evaluated in their order, the first rule that matches decides: a capture rule hands the flow to the handler, which relays it, mirrors its DNS and logs it, a pass rule relays it directly, a reject rule refuses it, "+
		"and what no rule matches is relayed directly; a rule of a protocol or of domains has the flow read for -sniff-timeout before the rules decide. "+
		"Without any, every flow is handed to the handler; ICMP always is. "+
		"Without -route and -exclude, the rules route into the TUN what they may capture or reject, and leave to the system's routes the destinations a pass rule lets through whatever the traffic to them is, such as 'pass->@reserved', of the families of -addr but the blocks no route reaches. "+
		"Such as -rule 'pass->@reserved' -rule 'reject:quic' -rule tcp -rule udp")
	flag.Func("set", "a named set of networks the rules name among their destinations or their sources as @NAME, repeatable: NAME=DESTINATIONS, NAME made as the NAME of a rule, DESTINATIONS a comma-separated list of CIDRs and IPs of IPv4 and IPv6, "+
		"such as -set office=10.1.0.0/16,192.0.2.7 -rule 'tcp->@office'", func(value string) error {
		name, list, ok := strings.Cut(value, "=")
		if !ok {
			return errors.New("want NAME=DESTINATIONS")
		}
		if _, ok := s.serve.Sets[name]; ok {
			return fmt.Errorf("the set %q is given twice", name)
		}
		var set []netip.Prefix
		for item := range strings.SplitSeq(list, ",") {
			p, err := rule.ParseNetwork(strings.TrimSpace(item))
			if err != nil {
				return err
			}
			set = append(set, p)
		}
		if err := (tun.Sets{name: set}).Check(); err != nil {
			return err
		}
		if s.serve.Sets == nil {
			s.serve.Sets = tun.Sets{}
		}
		s.serve.Sets[name] = set
		return nil
	})
	s.relay.ICMP = true
	flags.Relay(flag.CommandLine, &s.relay)
	flag.Lookup("sniff-timeout").Usage = "how long -sniff, and a rule of a protocol or of domains, wait for the client to send what tells the domain and the protocol (0 means 300ms)"
	flag.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.DurationVar(&s.serve.KeepAliveIdle, "tcp-keepalive-idle", 0, "how long a TCP client may stay silent before it is sent keepalive probes (0 means 60s)")
	flag.DurationVar(&s.serve.KeepAliveInterval, "tcp-keepalive-interval", 0, "time between TCP keepalive probes (0 means 15s)")
	flag.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.IntVar(&s.serve.MaxICMPSessions, "max-icmp-sessions", 0, "most ICMP echo sessions live at once, the idlest ending for one more (0 means 1024, negative no limit)")
	flag.IntVar(&s.serve.SessionQueueLen, "session-queue-len", 0, "most datagrams a UDP or ICMP echo session holds for its handler, one more arriving dropped (0 means 128)")
	flag.IntVar(&s.serve.MaxTCPHandshakes, "max-tcp-handshakes", 0, "most TCP connections awaiting their target at once, the SYN of one more dropped (0 means 2048)")
	flag.Func("stack", `what terminates TCP: "gvisor", a gVisor netstack, or "mixed", the system's TCP, with UDP and ICMP in gVisor (default "gvisor")`, func(v string) error {
		switch st := tun.Stack(v); st {
		case tun.StackGVisor, tun.StackMixed:
			s.serve.Stack = st
			return nil
		}
		return fmt.Errorf("unknown stack %q, want gvisor or mixed", v)
	})
	flag.IntVar(&s.serve.LinkQueueLen, "link-queue-len", 0, "most packets held for the device to write, one more dropped (0 means 1024)")
	flag.BoolVar(&s.clean, "clean", false, "remove what an earlier run that was killed left behind, the policy rules of its -addr on Linux, and exit")
	flag.BoolVar(&s.explain, "explain", false, "print the routes the TUN would take and the rules the process would still decide its flows by, without opening anything or needing privileges, and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "tun: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if len(addrs) != 0 {
		cfg.Addresses = addrs
	}
	s.serve.MTU = cfg.MTU
	s.serve.Rules = rules.Values()
	cfg.Routes = flagRoutes(cfg.Addresses, s.serve, routes, excluded)
	s.serve.SniffTimeout = s.relay.SniffTimeout
	if err := checkRules(flag.CommandLine, s.serve); err != nil {
		fmt.Fprintf(os.Stderr, "tun: %v\n", err)
		os.Exit(2)
	}
	// The OS that routes the device's own addresses into it expects them to answer ICMP echo, and the ready page is next to them.
	for _, address := range cfg.Addresses {
		s.relay.Echo = append(s.relay.Echo, address.Addr())
	}
	s.relay.ReadyAddrs = capturedAddrs(s.serve, readyAddrs(cfg.Addresses), s.relay.ReadyPort)
	if s.explain {
		if err := explain(os.Stdout, *cfg, s.serve); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	// SIGHUP is sent when the terminal goes away; a process that died of it would not close the device, nor say the interface is down.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if err := run(ctx, s); err != nil {
		if errors.Is(err, elevated.ErrDenied) {
			fmt.Fprintln(os.Stderr, "tun: the privilege prompt was refused; accept it or run as root/administrator")
		} else {
			// The errors of package tun say "tun:" already, as those of package tproxy say "tproxy:".
			fmt.Fprintln(os.Stderr, err)
		}
		stop()
		os.Exit(1)
	}
}

// explain writes how a TUN of cfg served with opts splits its traffic between the routes and the process to w, see tun.Explain.
func explain(w io.Writer, cfg tun.Config, opts tun.Options) error {
	e, err := tun.Explain(cfg, opts)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, e.String())
	return err
}

func run(ctx context.Context, s settings) error {
	cfg := s.tun
	if s.clean {
		if err := elevated.Clean(ctx, cfg); err != nil {
			return err
		}
		log.Printf("nothing of an earlier run is left")
		return nil
	}
	dev, err := elevated.Open(ctx, cfg)
	if err != nil {
		return err
	}
	log.Printf("interface %s up, %d routes captured", dev.Interface, len(dev.Routes().Prefixes()))
	for _, w := range dev.Warnings {
		log.Printf("warning: %s", w)
	}
	log.Printf("the traffic is captured, press Ctrl-C to stop and restore the system")
	for _, url := range s.relay.ReadyURLs() {
		log.Printf("ready page at %s", url)
	}

	// The conns are those of package bypass, bound to the default interface; ICMP echo is relayed with sockets bound the same way.
	listen := bypass.NewListenConfig(dev.Routes)
	s.relay.ICMPListenConfig = listen
	dial, listenPacket := s.relay.Track(ctx, bypass.NewDialer(dev.Routes).DialContext, listen.ListenPacket)
	err = tun.Serve(ctx, dev, s.relay.Handler(dial, listenPacket), s.serve)
	if ctx.Err() != nil {
		log.Printf("interface %s down", dev.Interface)
		return nil
	}
	return err
}

// checkRules reports what of the rules of opts Serve would refuse, before the device is opened, a set of -set no rule names, which is surely a mistake, and a -dns flag fs set while the rules capture no DNS query over UDP, which it would change nothing of.
func checkRules(fs *flag.FlagSet, opts tun.Options) error {
	if len(opts.Rules) == 0 {
		if len(opts.Sets) != 0 {
			return errors.New("-set is given without any -rule to name it")
		}
		return nil
	}
	if err := rule.Check(opts.Rules, opts.Sets); err != nil {
		return err
	}
	named := map[string]bool{}
	for _, r := range opts.Rules {
		for _, name := range slices.Concat(r.Sets, r.SourceSets) {
			named[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(opts.Sets)) {
		if !named[name] {
			return fmt.Errorf("no rule names the set %q of -set", name)
		}
	}
	var dns []string
	fs.Visit(func(f *flag.Flag) {
		if strings.HasPrefix(f.Name, "dns") {
			dns = append(dns, "-"+f.Name)
		}
	})
	captures := slices.ContainsFunc(opts.Rules, func(r tun.Rule) bool {
		return r.Action == tun.ActionCapture && r.Network.Matches(tun.UDP) &&
			(len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(p tun.PortRange) bool { return p.Contains(53) }))
	})
	if len(dns) != 0 && !captures {
		return fmt.Errorf("%s apply to the DNS queries the rules capture, and no rule captures those over UDP: add -rule 'udp->53' before the others", strings.Join(dns, ", "))
	}
	return nil
}

// capturedAddrs returns the addresses of addrs whose TCP port the rules of opts hand to the handler: a connection to another never reaches it.
func capturedAddrs(opts tun.Options, addrs []netip.Addr, port uint16) []netip.Addr {
	var kept []netip.Addr
	for _, addr := range addrs {
		if opts.Decide(tun.Traffic{Network: tun.TCP, Dst: netip.AddrPortFrom(addr, port)}) == tun.ActionCapture {
			kept = append(kept, addr)
		}
	}
	return kept
}

// describedList is a list of prefixes whose usage describes its defaults rather than list them.
type describedList struct {
	*flags.List[netip.Prefix]
	defaults string
}

func (l *describedList) String() string {
	switch {
	case l == nil || l.List == nil:
		return ""
	case !l.IsSet():
		return l.defaults
	}
	return l.List.String()
}

// familiesRoute stands in -route for the whole of each family of -addr, which captureRoutes puts in its place once -addr is known: no prefix the flag parses is invalid.
var familiesRoute netip.Prefix

// newRouteFlags returns the values of -route, by default the whole of each family of -addr, and -exclude, by default tun.DefaultExclude.
func newRouteFlags() (routes, excluded *describedList) {
	return &describedList{flags.NewPrefixList([]netip.Prefix{familiesRoute}), "each family of -addr"},
		&describedList{flags.NewPrefixList(tun.DefaultExclude().Prefixes()), "the blocks no route reaches, loopback, link-local and multicast, but NAT64"}
}

// flagRoutes returns the routes of the flags: those of the rules of opts, with rules and without -route and -exclude, which route what the rules decide and leave what they let through whatever it is to the routes of the system;
// those of -route less -exclude otherwise, see captureRoutes.
func flagRoutes(addresses []netip.Prefix, opts tun.Options, routes, excluded *describedList) []netip.Prefix {
	if len(opts.Rules) != 0 && !routes.IsSet() && !excluded.IsSet() {
		return tun.RuleRoutes(addresses, opts.Rules, opts.Sets).Prefixes()
	}
	return captureRoutes(addresses, routes.Values(), excluded.Values())
}

// captureRoutes returns the routes of the flags: those of -route, with the whole of each family of addresses for familiesRoute, less those of -exclude.
func captureRoutes(addresses, routes, excluded []netip.Prefix) []netip.Prefix {
	var base netset.Prefixes
	for _, p := range routes {
		if p == familiesRoute {
			base = base.Union(netset.Families(addresses))
		} else {
			base = base.Union(netset.PrefixesOf(p))
		}
	}
	return base.Difference(netset.PrefixesOf(excluded...)).Prefixes()
}

// readyAddrs returns, for each of the device's addresses, the address that serves the ready page: the next one of its subnet, else the one before.
// The device's own would not do, as an OS like Linux answers its own addresses itself, without routing them into the device.
// It is never an IPv4 subnet's network or broadcast address, and an address whose subnet has no other gets none.
func readyAddrs(addresses []netip.Prefix) []netip.Addr {
	var addrs []netip.Addr
	for _, address := range addresses {
		subnet := address.Masked()
		usable := func(addr netip.Addr) bool {
			if !addr.IsValid() || !subnet.Contains(addr) {
				return false
			}
			// A /31 has neither a network nor a broadcast address.
			if addr.Is4() && subnet.Bits() < 31 {
				// The broadcast address is the last of the subnet.
				return addr != subnet.Addr() && subnet.Contains(addr.Next())
			}
			return true
		}
		if next := address.Addr().Next(); usable(next) {
			addrs = append(addrs, next)
		} else if prev := address.Addr().Prev(); usable(prev) {
			addrs = append(addrs, prev)
		}
	}
	return addrs
}
