package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/tun/flow"
)

// tracker dials and listens through Dialer and ListenConfig, keeping each conn it hands out until closed, so that those of a family can be closed together when the family's default interface changes:
// a socket stays bound to the interface it was made on, and on one that went away it would hang until it idles out.
type tracker struct {
	Dialer       flow.Dialer
	ListenConfig flow.ListenConfig

	mu    sync.Mutex
	conns map[closer]bool // the value is whether the conn is IPv6
}

type closer interface{ Close() error }

var (
	_ flow.Dialer       = (*tracker)(nil)
	_ flow.ListenConfig = (*tracker)(nil)
)

func (t *tracker) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := t.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, t: t}
	t.add(tc, isIPv6(conn.RemoteAddr()))
	return tc, nil
}

func (t *tracker) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := t.ListenConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc := &trackedPacketConn{PacketConn: pc, t: t}
	t.add(tc, isIPv6(pc.LocalAddr()))
	return tc, nil
}

func (t *tracker) add(c closer, ipv6 bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conns == nil {
		t.conns = map[closer]bool{}
	}
	t.conns[c] = ipv6
}

func (t *tracker) remove(c closer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, c)
}

// closeFamily closes every conn of the family still open, returning how many it closed.
func (t *tracker) closeFamily(ipv6 bool) int {
	t.mu.Lock()
	var closing []closer
	for c, v6 := range t.conns {
		if v6 == ipv6 {
			closing = append(closing, c)
		}
	}
	t.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
	return len(closing)
}

// isIPv6 reports whether addr is an IPv6 one other than an IPv4-mapped one.
func isIPv6(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return err == nil && ap.Addr().Unmap().Is6()
}

type trackedConn struct {
	net.Conn
	t *tracker
}

func (c *trackedConn) Close() error {
	c.t.remove(c)
	return c.Conn.Close()
}

// CloseWrite passes a half-close on, which the TCP handler relays.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

type trackedPacketConn struct {
	net.PacketConn
	t *tracker
}

func (c *trackedPacketConn) Close() error {
	c.t.remove(c)
	return c.PacketConn.Close()
}
