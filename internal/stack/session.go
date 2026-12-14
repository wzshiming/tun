package stack

import (
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// receive queues d on the live session of key, first starting it and its flow if none is live; once Serve is shutting down it drops d instead.
// newConn makes the conn of a new session, and quotes the packet of d as quote does, for an ICMP error refusing the flow.
// The session's replies share the routeCache newConn gets, which is released once the flow ends.
// Reject closes the session, which drops its datagrams, and RejectICMP sends the ICMP error before it does.
func receive[K comparable](g *gateway, t *capture.Sessions[K, struct{}], key K, d capture.Datagram, network string, target, client netip.AddrPort, newConn func(*capture.Session, *routeCache) (conn net.Conn, quoted []byte)) {
	c, _, evicted, ok := t.Session(key, func(c *capture.Session) struct{} {
		routes := &routeCache{s: g.s}
		conn, quoted := newConn(c, routes)
		f := capture.NewFlow(network, target, client, func() (net.Conn, error) { return conn, nil }, capture.Refuse{
			Reject: func() { c.Close() },
			RejectICMP: func(e netflow.ICMPError) {
				defer c.Close()
				if err := writeICMPError(nil, routes, netProtoOf(client.Addr()), target.Addr(), client.Addr(), e, quoted); err != nil {
					g.logf("%s -> %s %s: failed to refuse with %v: %v", client, network, target, e, err)
				}
			},
		})
		g.flows.Go(func() {
			defer routes.release()
			capture.Serve(g.ctx, g.handler, f, 0, g.logger)
		})
		return struct{}{}
	})
	if !ok {
		return
	}
	if evicted {
		g.logf("%s -> %s %s: one session more than the %d live at once, ended the one idle longest", client, network, target, t.Max)
	}
	c.Deliver(d)
}

// routeCache keeps the route of a session's latest reply, so the replies after it from the same address skip FindRoute, which under spoofing also makes and removes a temporary address each time.
// It holds a reference to the route until release, after which every reply looks its route up again.
type routeCache struct {
	s     *stack.Stack
	mu    sync.Mutex
	src   netip.Addr
	dst   netip.Addr
	route *stack.Route
	done  bool
}

// get returns the route from src to dst, which the caller releases.
func (c *routeCache) get(netProto tcpip.NetworkProtocolNumber, src, dst netip.Addr) (*stack.Route, tcpip.Error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.route != nil && c.src == src && c.dst == dst {
		c.route.Acquire()
		return c.route, nil
	}
	route, e := c.s.FindRoute(nicID, tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice()), netProto, false)
	if e != nil || c.done {
		return route, e
	}
	if c.route != nil {
		c.route.Release()
	}
	route.Acquire()
	c.src, c.dst, c.route = src, dst, route
	return route, nil
}

// release drops the cached route and stops caching.
func (c *routeCache) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.done = true
	if c.route != nil {
		c.route.Release()
		c.route = nil
	}
}

// writePacket sends payload from src to dst, over a route from routes, under a transport header of hdrLen bytes, which fill writes, and touches c, if not nil, once it is sent.
func writePacket(c *capture.Session, routes *routeCache, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, src, dst netip.Addr, hdrLen int, payload []byte, fill func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte)) tcpip.Error {
	route, e := routes.get(netProto, src, dst)
	if e != nil {
		return e
	}
	defer route.Release()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: hdrLen + int(route.MaxHeaderLength()),
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = transProto
	fill(route, pkt, pkt.TransportHeader().Push(hdrLen))
	if e := route.WritePacket(stack.NetworkHeaderParams{Protocol: transProto, TTL: route.DefaultTTL()}, pkt); e != nil {
		return e
	}
	if c != nil {
		c.Touch()
	}
	return nil
}
