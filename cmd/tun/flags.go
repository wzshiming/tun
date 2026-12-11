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

	"github.com/wzshiming/netflow/relay"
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

// prefixList is the -bypass and -include flags: a list of prefixes that is its defaults until a flag sets it.
// Each value is a comma-separated list of CIDR prefixes, of IP addresses, each for itself alone, or "default" for the defaults; an empty value adds nothing, so that a list given only empty values is empty.
type prefixList struct {
	defaults []netip.Prefix
	list     []netip.Prefix
	set      bool
}

func newPrefixList(defaults []netip.Prefix) *prefixList {
	return &prefixList{defaults: slices.Clone(defaults)}
}

func (p *prefixList) String() string {
	if p == nil {
		return ""
	}
	list := p.get()
	s := make([]string, len(list))
	for i, v := range list {
		s[i] = v.String()
	}
	return strings.Join(s, ",")
}

// Set adds the prefixes of v to those of the flags before it, replacing the defaults.
func (p *prefixList) Set(v string) error {
	var add []netip.Prefix
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, p.defaults...)
		default:
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				addr, addrErr := netip.ParseAddr(item)
				if addrErr != nil {
					return err
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			add = append(add, prefix)
		}
	}
	p.list = append(p.list, add...)
	p.set = true
	return nil
}

// get returns the list the flags gave, else the defaults.
func (p *prefixList) get() []netip.Prefix {
	if !p.set {
		return slices.Clone(p.defaults)
	}
	return slices.Clone(p.list)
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
