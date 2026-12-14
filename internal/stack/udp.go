package stack

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// handleUDP runs on the packet goroutine for every UDP packet, as no UDP endpoint is ever registered: it drops a datagram failing the length or checksum check, else queues it on its client endpoint's session, starting the session and its flow if none is live.
func (g *gateway) handleUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	netHdr := pkt.Network()
	lengthValid, csumValid := header.UDPValid(
		header.UDP(pkt.TransportHeader().Slice()),
		func() uint16 { return pkt.Data().Checksum() },
		uint16(pkt.Data().Size()),
		pkt.NetworkProtocolNumber,
		netHdr.SourceAddress(),
		netHdr.DestinationAddress(),
		pkt.RXChecksumValidated)
	if !lengthValid || !csumValid {
		return true
	}
	d := capture.Datagram{Payload: pkt.Data().AsRange().ToSlice(), Target: addrPort(id.LocalAddress, id.LocalPort)}
	client := addrPort(id.RemoteAddress, id.RemotePort)
	receive(g, &g.udp, client, d, "udp", d.Target, client, func(c *capture.Session, routes *routeCache) (net.Conn, []byte) {
		reply := udpReply{session: c, routes: routes, netProto: pkt.NetworkProtocolNumber, client: client}
		conn := &capture.PacketConn{Session: c, Client: client, Target: d.Target, WriteFrom: reply.writeFrom, SendICMP: reply.sendICMP}
		return conn, quote(reply.netProto, header.UDPProtocolNumber, client.Addr(), d.Target.Addr(), append(bytes.Clone(pkt.TransportHeader().Slice()), d.Payload...))
	})
	return true
}

// udpReply carries the datagrams of a UDP session back to its client, writing them into the stack.
type udpReply struct {
	session  *capture.Session
	routes   *routeCache
	netProto tcpip.NetworkProtocolNumber
	client   netip.AddrPort
}

// sendICMP sends the client the ICMP error e from target, about a datagram it sent there, a specified address of the client's IP family.
func (c udpReply) sendICMP(e netflow.ICMPError, target netip.AddrPort) error {
	if err := c.checkSource(target.Addr().Unmap()); err != nil {
		return fmt.Errorf("stack: write icmp from %v: %w", target, err)
	}
	quoted := quote(c.netProto, header.UDPProtocolNumber, c.client.Addr(), target.Addr(), udpHeader(c.client.Port(), target.Port()))
	return writeICMPError(c.session, c.routes, c.netProto, target.Addr(), c.client.Addr(), e, quoted)
}

// checkSource checks that ip, the source of a packet to the client, is a specified address of the client's IP family.
func (c udpReply) checkSource(ip netip.Addr) error {
	if ip.IsUnspecified() {
		return errors.New("unspecified address")
	}
	if (c.netProto == header.IPv4ProtocolNumber) != ip.Is4() {
		return fmt.Errorf("not of the IP family of client %v", c.client)
	}
	return nil
}

// writeFrom sends b to the client as a datagram from src, a specified address of the client's IP family.
func (c udpReply) writeFrom(b []byte, src netip.AddrPort) (int, error) {
	ip := src.Addr().Unmap()
	if err := c.checkSource(ip); err != nil {
		return 0, fmt.Errorf("stack: write udp from %v: %w", src, err)
	}
	maxSize := 65527
	if c.netProto == header.IPv4ProtocolNumber {
		maxSize = 65507
	}
	if len(b) > maxSize {
		return 0, fmt.Errorf("stack: write udp from %v: %d-byte datagram exceeds %d bytes", src, len(b), maxSize)
	}
	e := writePacket(c.session, c.routes, c.netProto, header.UDPProtocolNumber, ip, c.client.Addr(), header.UDPMinimumSize, b, func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte) {
		udpHdr := header.UDP(hdr)
		length := uint16(pkt.Size())
		udpHdr.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: c.client.Port(), Length: length})
		xsum := udpHdr.CalculateChecksum(checksum.Combine(route.PseudoHeaderChecksum(header.UDPProtocolNumber, length), pkt.Data().Checksum()))
		// A computed zero is sent as all ones, zero meaning no checksum.
		if xsum != math.MaxUint16 {
			xsum = ^xsum
		}
		udpHdr.SetChecksum(xsum)
	})
	if e != nil {
		return 0, fmt.Errorf("stack: write udp from %v: %s", src, e)
	}
	return len(b), nil
}
