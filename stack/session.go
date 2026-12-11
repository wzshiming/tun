package stack

import (
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow/capture"
)

// receive queues d on the live session of key, first starting it and its flow, whose conn newConn makes, if none is live; once Serve is shutting down it drops d instead.
func receive[K comparable](g *gateway, t *capture.Sessions[K, struct{}], key K, d capture.Datagram, network string, target, client netip.AddrPort, newConn func(*capture.Session) net.Conn) {
	c, _, evicted, ok := t.Session(key, func(c *capture.Session) struct{} {
		conn := newConn(c)
		f := capture.NewFlow(network, target, client, func() (net.Conn, error) { return conn, nil }, func() { c.Close() })
		g.flows.Go(func() { capture.Serve(g.ctx, g.handler, f, 0, g.logger) })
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

// writePacket sends payload from src to dst under a transport header of hdrLen bytes, which fill writes, and touches c once it is sent.
func writePacket(c *capture.Session, s *stack.Stack, netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, src, dst netip.Addr, hdrLen int, payload []byte, fill func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte)) tcpip.Error {
	route, e := s.FindRoute(nicID, tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice()), netProto, false)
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
	c.Touch()
	return nil
}
