// Command tun captures the system's traffic into a TUN device, forwards every
// flow directly through the physical interface and logs it.
// It serves a page saying ready over HTTP at port 80, or that of -ready-port, of the address next to each of the device's, by default http://198.18.0.2/ and http://[fd00:6a77:7761::2]/, which answers once the device captures and the flows are served.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/wzshiming/netflow/relay"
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
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		os.Exit(elevated.Helper(os.Args[2:]))
	}

	s := settings{tun: tun.DefaultConfig()}
	cfg := &s.tun
	var addrs addrList
	defaultAddrs := addrList(cfg.Addresses)
	bypassed := newPrefixList(cfg.Bypass)
	included := newPrefixList(cfg.Include)
	flag.Var(&addrs, "addr", fmt.Sprintf("TUN address in CIDR form, repeatable (default %s)", (&defaultAddrs).String()))
	flag.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN MTU")
	flag.Var(bypassed, "bypass", "destination CIDRs or IPs left to the existing routes, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.Var(included, "include", "destination CIDRs or IPs within -bypass captured all the same, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.StringVar(&cfg.Name, "name", cfg.Name, "interface name (ignored on macOS)")
	// The flags of what only one system configures are that system's alone.
	if runtime.GOOS == "linux" {
		flag.IntVar(&cfg.Table, "table", cfg.Table, "routing table of the capture routes, given -clean too (0 means 7632238)")
		flag.IntVar(&cfg.RulePriority, "rule-priority", cfg.RulePriority, "priority of the first policy rule, the others taking the next one, given -clean too (0 means 32761)")
	}
	if runtime.GOOS == "windows" {
		flag.IntVar(&cfg.RingCapacity, "ring-capacity", cfg.RingCapacity, "bytes of each Wintun ring, a power of two from 131072 to 67108864 (0 means 8 MiB)")
	}
	flag.StringVar(&cfg.GUID, "guid", cfg.GUID, "GUID of the Wintun adapter (default derived from -name; ignored outside Windows)")
	s.relay.ICMP = true
	relayFlags(flag.CommandLine, &s.relay)
	flag.DurationVar(&s.serve.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.DurationVar(&s.serve.KeepAliveIdle, "tcp-keepalive-idle", 0, "how long a TCP client may stay silent before it is sent keepalive probes (0 means 60s)")
	flag.DurationVar(&s.serve.KeepAliveInterval, "tcp-keepalive-interval", 0, "time between TCP keepalive probes (0 means 15s)")
	flag.IntVar(&s.serve.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.IntVar(&s.serve.MaxICMPSessions, "max-icmp-sessions", 0, "most ICMP echo sessions live at once, the idlest ending for one more (0 means 1024, negative no limit)")
	flag.IntVar(&s.serve.SessionQueueLen, "session-queue-len", 0, "most datagrams a UDP or ICMP echo session holds for its handler, one more arriving dropped (0 means 128)")
	flag.IntVar(&s.serve.MaxTCPHandshakes, "max-tcp-handshakes", 0, "most TCP connections awaiting their target at once, the SYN of one more dropped (0 means 2048)")
	flag.IntVar(&s.serve.LinkQueueLen, "link-queue-len", 0, "most packets held for the device to write, one more dropped (0 means 1024)")
	flag.BoolVar(&s.clean, "clean", false, "remove what an earlier run that was killed left behind, the policy rules of its -addr on Linux, and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "tun: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if len(addrs) != 0 {
		cfg.Addresses = addrs
	}
	cfg.Bypass = bypassed.get()
	cfg.Include = included.get()
	s.serve.MTU = cfg.MTU
	// The OS that routes the device's own addresses into it expects them to answer ICMP echo, and the ready page is next to them.
	for _, address := range cfg.Addresses {
		s.relay.Echo = append(s.relay.Echo, address.Addr())
	}
	s.relay.ReadyAddrs = readyAddrs(cfg.Addresses)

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
	capture := tun.CaptureRoutes(cfg)
	log.Printf("interface %s up, %d routes captured", dev.Interface, len(capture))
	for _, w := range dev.Warnings {
		log.Printf("warning: %s", w)
	}
	log.Printf("the traffic is captured, press Ctrl-C to stop and restore the system")
	for _, url := range s.relay.ReadyURLs() {
		log.Printf("ready page at %s", url)
	}

	// The conns are those of package bypass, bound to the default interface; ICMP echo is relayed with sockets bound the same way.
	listen := bypass.NewListenConfig(capture)
	s.relay.ICMPListenConfig = listen
	dial, listenPacket := s.relay.Track(ctx, bypass.NewDialer(capture).DialContext, listen.ListenPacket)
	err = tun.Serve(ctx, dev, s.relay.Handler(dial, listenPacket), s.serve)
	if ctx.Err() != nil {
		log.Printf("interface %s down", dev.Interface)
		return nil
	}
	return err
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
