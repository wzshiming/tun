// Package bypass keeps a TUN consumer's own sockets off the TUN by binding them to the physical default-route interface, which package defaultroute of netflow tells,
// or to an interface the caller names.
//
// The destinations to keep off are a function, so that they follow a TUN whose routes change: the Routes method of a tun.Device is one.
// A set that does not change is func() netset.Prefixes { return set }.
package bypass

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/netset"
)

// Dialer dials the connections that stay off the TUN: NewDialer sets its Control, and the rest of a net.Dialer, Timeout among them, is the caller's.
// It is a net.Dialer, which a caller of the standard library takes as one, and has the name of tproxy's: a program that uses either package dials the same way.
type Dialer = net.Dialer

// ListenConfig opens the packet sockets that stay off the TUN: NewListenConfig sets its Control.
// It is a net.ListenConfig, as an icmp.Handler of netflow takes one, and has the name of tproxy's.
type ListenConfig = net.ListenConfig

type boundIface struct {
	Index int
	Name  string
}

type lookupFunc func(ipv6 bool) (boundIface, error)

type bindFunc func(c syscall.RawConn, iface boundIface, ipv6 bool) error

// changeSource tells the default-route cache when its entries may be stale.
type changeSource interface {
	// generation returns a number that grows with each route or interface change, and whether changes are being watched at all.
	generation() (gen uint64, watching bool)
}

// routeChanges is the changeSource of the machine: the changes package defaultroute hears of, which it starts watching at the first generation asked for.
type routeChanges struct{}

func (routeChanges) generation() (uint64, bool) { return defaultroute.Generation() }

// NewDialer returns a dialer that binds sockets for destinations in capture, as it is at dial time, to the default-route interface current at dial time.
// It looks the interface up again as soon as the OS announces a route or interface change, see defaultroute.Watch, and at least once a
// minute; where route changes cannot be watched, at least once a second.
func NewDialer(capture func() netset.Prefixes) *Dialer {
	// Platforms without interface binding leave bindDefault nil.
	if bindDefault == nil {
		return &net.Dialer{}
	}
	return newDialer(capture, lookupDefault, bindDefault, time.Now, routeChanges{})
}

// NewDialerOn is NewDialer that binds to the interface named iface, whichever interface the default route leaves through:
// for a machine with more than one way out, or a TUN whose routes take the default interface's own destinations.
// The interface need not be there yet: a dial fails while it is not, and finds it once it is.
func NewDialerOn(iface string, capture func() netset.Prefixes) *Dialer {
	if bindDefault == nil {
		return &net.Dialer{}
	}
	return newDialer(capture, lookupNamed(iface), bindDefault, time.Now, routeChanges{})
}

func newDialer(capture func() netset.Prefixes, lookup lookupFunc, bind bindFunc, now func() time.Time, changes changeSource) *net.Dialer {
	b := &defaultBinder{lookup: lookup, bind: bind, now: now, changes: changes}
	d := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			ipv6, ok := shouldBind(network, address, capture())
			if !ok {
				return nil
			}
			return b.bindSocket(c, ipv6)
		},
	}
	// DNS server addresses are IP literals, so resolving through d never recurses.
	d.Resolver = &net.Resolver{PreferGo: true, Dial: d.DialContext}
	return d
}

// NewListenConfig returns a listen config that binds every IP socket to the default-route interface of its family;
// Unix sockets are left unbound. Listen on "udp4"/"udp6" (or "tcp4"/"tcp6") or on a literal IP address to pick the family.
// A bare "udp" or "tcp" with a wildcard or host-name address takes the family net chooses, usually IPv6 on a dual-stack
// host, so it binds to the IPv6 default interface and fails with defaultroute.ErrNoDefaultRoute on a host routing only IPv4.
// Any family without a default route fails the same way.
// The interface is fixed when the socket is created: a later default-route change does not move the socket, so a caller
// that wants sockets to follow it closes them on a Change from defaultroute.Watch. New sockets follow it as NewDialer's do.
// A socket opened while capture is empty is left unbound, and a platform that cannot bind yields a zero-value ListenConfig.
func NewListenConfig(capture func() netset.Prefixes) *ListenConfig {
	if bindDefault == nil {
		return &net.ListenConfig{}
	}
	return newListenConfig(capture, lookupDefault, bindDefault, time.Now, routeChanges{})
}

// NewListenConfigOn is NewListenConfig that binds to the interface named iface, as NewDialerOn does.
func NewListenConfigOn(iface string, capture func() netset.Prefixes) *ListenConfig {
	if bindDefault == nil {
		return &net.ListenConfig{}
	}
	return newListenConfig(capture, lookupNamed(iface), bindDefault, time.Now, routeChanges{})
}

func newListenConfig(capture func() netset.Prefixes, lookup lookupFunc, bind bindFunc, now func() time.Time, changes changeSource) *net.ListenConfig {
	b := &defaultBinder{lookup: lookup, bind: bind, now: now, changes: changes}
	return &net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			switch network {
			case "unix", "unixgram", "unixpacket":
				return nil
			}
			if capture().IsEmpty() {
				return nil
			}
			ipv6, err := listenFamily(network, address)
			if err != nil {
				return err
			}
			return b.bindSocket(c, ipv6)
		},
	}
}

// listenFamily takes the family from the network's 4 or 6 suffix, which net always adds before calling Control for IP
// listens, else from address's literal IP; it fails for anything else, reachable only by calling Control directly.
func listenFamily(network, address string) (ipv6 bool, err error) {
	switch network {
	case "tcp4", "udp4", "ip4":
		return false, nil
	case "tcp6", "udp6", "ip6":
		return true, nil
	}
	if ip, err := netip.ParseAddr(hostOf(address)); err == nil && !ip.IsUnspecified() {
		return ip.Unmap().Is6(), nil
	}
	return false, fmt.Errorf("bypass: %s listen address %q must name the family (use udp4/udp6 or a literal address)", network, address)
}

// hostOf returns address's host; Control receives ip networks' addresses without a port.
func hostOf(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// defaultBinder binds sockets to the family's default-route interface, looked up through a per-family cache.
type defaultBinder struct {
	cache   routeCache
	lookup  lookupFunc
	bind    bindFunc
	now     func() time.Time
	changes changeSource
}

func (b *defaultBinder) bindSocket(c syscall.RawConn, ipv6 bool) error {
	gen, watching := b.changes.generation()
	iface, err := b.cache.get(ipv6, b.now(), gen, watching, b.lookup)
	if err != nil {
		return err
	}
	if err := b.bind(c, iface, ipv6); err != nil {
		// The interface may be gone, so the next socket looks it up again.
		b.cache.invalidate(ipv6)
		return err
	}
	return nil
}

func lookupDefault(ipv6 bool) (boundIface, error) {
	network := "ip4"
	if ipv6 {
		network = "ip6"
	}
	iface, err := defaultroute.Interface(network)
	if err != nil {
		return boundIface{}, err
	}
	return boundIface{Index: iface.Index, Name: iface.Name}, nil
}

// lookupNamed returns the lookup of the interface named iface, for either family.
func lookupNamed(iface string) lookupFunc {
	return func(bool) (boundIface, error) {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			return boundIface{}, fmt.Errorf("bypass: %w", err)
		}
		return boundIface{Index: i.Index, Name: i.Name}, nil
	}
}

func shouldBind(network, address string, capture netset.Prefixes) (ipv6 bool, ok bool) {
	literal, err := netip.ParseAddr(hostOf(address))
	if err != nil {
		return false, false
	}
	ip := literal.Unmap()
	switch network {
	case "tcp", "udp", "ip":
		ipv6 = ip.Is6()
	case "tcp4", "udp4", "ip4":
		if !ip.Is4() {
			return false, false
		}
	case "tcp6", "udp6", "ip6":
		// The socket is IPv6 even when the literal is IPv4-mapped.
		if !literal.Is6() {
			return false, false
		}
		ipv6 = true
	default:
		return false, false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false, false
	}
	if !capture.Contains(ip) {
		return false, false
	}
	return ipv6, true
}

const (
	// routeTTL is how long a lookup is kept while route changes cannot be watched.
	routeTTL = time.Second
	// watchedRouteTTL is how long a lookup is kept while route changes are watched, a fallback should an event be missed.
	watchedRouteTTL = time.Minute
)

type routeEntry struct {
	iface   boundIface
	err     error
	gen     uint64
	expires time.Time
}

// routeCache caches failed lookups too, so a missing route costs one lookup per change or TTL rather than one per dial.
// An entry holds until it expires or a route change, which gen counts, comes after it.
type routeCache struct {
	mu      sync.Mutex
	entries map[bool]routeEntry
}

func (c *routeCache) get(ipv6 bool, now time.Time, gen uint64, watching bool, lookup lookupFunc) (boundIface, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[ipv6]; ok && e.gen == gen && now.Before(e.expires) {
		return e.iface, e.err
	}
	iface, err := lookup(ipv6)
	if c.entries == nil {
		c.entries = make(map[bool]routeEntry, 2)
	}
	ttl := routeTTL
	if watching {
		ttl = watchedRouteTTL
	}
	c.entries[ipv6] = routeEntry{iface: iface, err: err, gen: gen, expires: now.Add(ttl)}
	return iface, err
}

func (c *routeCache) invalidate(ipv6 bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, ipv6)
}
