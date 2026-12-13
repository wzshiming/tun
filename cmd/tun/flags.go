// The flags of this file are those tun and tproxy share: the file is the same in both commands, and a change to it is made to both.

package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/relay"
)

// list is a flag of a list that is its defaults until a flag sets it.
// Each value is a comma-separated list of items, or "default" for the defaults; an empty value adds nothing, so that a list given only empty values is empty.
type list[T any] struct {
	defaults []T
	list     []T
	set      bool
	parse    func(string) (T, error)
}

// newPrefixList returns a list of CIDR prefixes and IP addresses, each for itself alone.
func newPrefixList(defaults []netip.Prefix) *list[netip.Prefix] {
	return &list[netip.Prefix]{defaults: slices.Clone(defaults), parse: parsePrefix}
}

func (l *list[T]) String() string {
	if l == nil {
		return ""
	}
	items := l.get()
	s := make([]string, len(items))
	for i, v := range items {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}

// Set adds the items of v to those of the flags before it, replacing the defaults.
func (l *list[T]) Set(v string) error {
	var add []T
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, l.defaults...)
		default:
			parsed, err := l.parse(item)
			if err != nil {
				return err
			}
			add = append(add, parsed)
		}
	}
	l.list = append(l.list, add...)
	l.set = true
	return nil
}

// get returns the list the flags gave, else the defaults.
func (l *list[T]) get() []T {
	if !l.set {
		return slices.Clone(l.defaults)
	}
	return slices.Clone(l.list)
}

func parsePrefix(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return netip.Prefix{}, err
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	return prefix, nil
}

// relayFlags defines on fs the flags of the handler c describes, -icmp-idle only with c.ICMP, and sets c's ReadyPort and ResetOnChange to their defaults.
func relayFlags(fs *flag.FlagSet, c *relay.Config) {
	fs.Func("dns", "host:port of a DNS server mirrored, over TCP, for every DNS query to port 53, repeatable: a later one is asked when the earlier ones fail (default the server the query is addressed to)", func(v string) error {
		if err := checkHostPort(v); err != nil {
			return err
		}
		c.DNS = append(c.DNS, v)
		return nil
	})
	fs.DurationVar(&c.DNSIdle, "dns-idle", 0, "how long a DNS flow may idle, and a DNS query wait for its answer (0 means 10s)")
	fs.IntVar(&c.DNSCacheSize, "dns-cache-size", 0, "most DNS replies kept to answer later queries (0 means 4096, negative disables the cache)")
	fs.DurationVar(&c.DNSStale, "dns-stale", 0, "how long past its lifetime a kept DNS reply still answers while the server gives no new one (0 means 24h, negative not at all)")
	fs.DurationVar(&c.DNSFailedFor, "dns-failed-for", 0, "how long a -dns server that failed to answer is asked after the others (0 means 30s, negative not at all)")
	// The DNS filters are c's DNSMiddleware, made again from both flags whenever either is set.
	var filterA, filterAAAA bool
	filter := func(set *bool) func(string) error {
		return func(v string) error {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return err
			}
			*set = b
			c.DNSMiddleware = nil
			if filterA {
				c.DNSMiddleware = append(c.DNSMiddleware, dns.FilterA(nil))
			}
			if filterAAAA {
				c.DNSMiddleware = append(c.DNSMiddleware, dns.FilterAAAA(nil))
			}
			return nil
		}
	}
	fs.BoolFunc("dns-filter-ipv4", "answer DNS queries without IPv4 addresses, so that clients connect over IPv6 alone: for a network or proxy out that has no IPv4 (A queries get no records, A records and ipv4hint are taken out of other replies)", filter(&filterA))
	fs.BoolFunc("dns-filter-ipv6", "answer DNS queries without IPv6 addresses, so that clients connect over IPv4 alone: for a network or proxy out that has no IPv6 (AAAA queries get no records, AAAA records and ipv6hint are taken out of other replies)", filter(&filterAAAA))
	fs.BoolVar(&c.Sniff, "sniff", false, "find the domain of each TCP flow and UDP session in what its client sends first, the server name of TLS and QUIC or the Host of HTTP, and log the flow with it; a TCP flow is then accepted before its target is dialled, and a protocol whose server speaks first waits -sniff-timeout")
	fs.DurationVar(&c.SniffTimeout, "sniff-timeout", 0, "how long -sniff waits for the client to send what tells the domain (0 means 300ms)")
	fs.DurationVar(&c.TCPHalfCloseIdle, "tcp-half-close-idle", 0, "how long a half-closed TCP connection may idle (0 means 60s)")
	fs.DurationVar(&c.UDPIdle, "udp-idle", 0, "how long a UDP session may idle (0 means 60s)")
	if c.ICMP {
		fs.DurationVar(&c.ICMPIdle, "icmp-idle", 0, "how long an ICMP echo session may idle (0 means 30s)")
	}
	c.ReadyPort = 80
	fs.Func("ready-port", "port of the ready page, 0 to serve none (default 80)", func(v string) error {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return fmt.Errorf("%q is not a number from 0 to 65535", v)
		}
		c.ReadyPort = uint16(n)
		return nil
	})
	fs.BoolVar(&c.ResetOnChange, "reset-on-change", true, "close the TCP connections and UDP sessions of a family when its default interface changes, so that clients reconnect through the new one at once rather than hang until they time out")
}

// checkHostPort reports why v is not the host:port of a -dns server.
func checkHostPort(v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("missing host")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("port %q is not a number from 1 to 65535", port)
	}
	return nil
}
