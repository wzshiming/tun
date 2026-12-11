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
	"strings"
	"syscall"

	"github.com/wzshiming/netflow/prefixes"
	"github.com/wzshiming/netflow/relay"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/stack"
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
	stack stack.Options
	// relay is the handler the flows are served with.
	relay relay.Config
	// clean removes what an earlier run left behind and exits.
	clean bool
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == tun.HelperCommand {
		os.Exit(tun.Helper(os.Args[2:]))
	}

	var s settings
	cfg := &s.tun
	var addrs addrList
	bypassed := relay.NewPrefixList(prefixes.NotRouted())
	included := relay.NewPrefixList(prefixes.NAT64())
	flag.Var(&addrs, "addr", "TUN address in CIDR form, repeatable (default 198.18.0.1/30 and fd00:6a77:7761::1/64)")
	flag.IntVar(&cfg.MTU, "mtu", 1500, "TUN MTU")
	flag.Var(bypassed, "bypass", "destination CIDRs or IPs left to the existing routes, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.Var(included, "include", "destination CIDRs or IPs within -bypass captured all the same, comma-separated and repeatable; any given replace the defaults, which \"default\" names, and an empty value given alone leaves none")
	flag.StringVar(&cfg.Name, "name", "tun", "interface name (ignored on macOS)")
	s.relay.ICMP = true
	s.relay.RegisterFlags(flag.CommandLine)
	flag.DurationVar(&s.stack.AnswerTimeout, "answer-timeout", 0, "how long a TCP connection may wait for its target to be dialled (0 means 30s)")
	flag.DurationVar(&s.stack.KeepAliveIdle, "tcp-keepalive-idle", 0, "how long a TCP client may stay silent before it is sent keepalive probes (0 means 60s)")
	flag.DurationVar(&s.stack.KeepAliveInterval, "tcp-keepalive-interval", 0, "time between TCP keepalive probes (0 means 15s)")
	flag.IntVar(&s.stack.MaxUDPSessions, "max-udp-sessions", 0, "most UDP sessions live at once, the idlest ending for one more (0 means 4096, negative no limit)")
	flag.IntVar(&s.stack.MaxICMPSessions, "max-icmp-sessions", 0, "most ICMP echo sessions live at once, the idlest ending for one more (0 means 1024, negative no limit)")
	flag.BoolVar(&s.clean, "clean", false, "remove what an earlier run that was killed left behind, the policy rules of its -addr on Linux, and exit")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "tun: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	if len(addrs) == 0 {
		addrs = addrList{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")}
	}
	cfg.Addresses = addrs
	cfg.Bypass = bypassed.Get()
	cfg.Include = included.Get()
	s.stack.MTU = cfg.MTU
	s.stack.Logger = log.Default()
	// The OS that routes the device's own addresses into it expects them to answer ICMP echo, and the ready page is next to them.
	for _, address := range cfg.Addresses {
		s.relay.Echo = append(s.relay.Echo, address.Addr())
	}
	s.relay.ReadyAddrs = readyAddrs(cfg.Addresses)

	// SIGHUP is sent when the terminal goes away; a process that died of it would not close the device, nor say the interface is down.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	if err := run(ctx, s); err != nil {
		if errors.Is(err, tun.ErrDenied) {
			fmt.Fprintln(os.Stderr, "tun: the privilege prompt was refused; accept it or run as root/administrator")
		} else {
			fmt.Fprintln(os.Stderr, "tun:", err)
		}
		stop()
		os.Exit(1)
	}
}

func run(ctx context.Context, s settings) error {
	cfg := s.tun
	if s.clean {
		if err := tun.Clean(ctx, cfg); err != nil {
			return err
		}
		log.Printf("nothing of an earlier run is left")
		return nil
	}
	dev, err := tun.Open(ctx, cfg)
	if err != nil {
		return err
	}
	capture := tun.CaptureRoutes(cfg)
	log.Printf("interface %s up, %d routes captured", dev.Interface, len(capture))
	for _, w := range dev.Warnings {
		log.Printf("warning: %s", w)
	}
	for _, url := range s.relay.ReadyURLs() {
		log.Printf("ready page at %s", url)
	}

	// The conns are those of package bypass, bound to the default interface; ICMP echo is relayed with sockets bound the same way.
	listen := bypass.NewListenConfig(capture)
	s.relay.ICMPListenConfig = listen
	dial, listenPacket := s.relay.Track(ctx, bypass.NewDialer(capture).DialContext, listen.ListenPacket)
	err = stack.Serve(ctx, dev.Device, s.relay.Handler(dial, listenPacket), s.stack)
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
