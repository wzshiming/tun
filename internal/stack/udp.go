package stack

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// handleUDP runs on the packet goroutine for every UDP packet directUDP leaves to the stack, as no UDP endpoint is ever registered: it drops a datagram failing the length or checksum check, else queues it on its client endpoint's session, starting the session and its flow if none is live.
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
	datagram := datagramBuffers.Get().(*bytes.Buffer)
	defer datagramBuffers.Put(datagram)
	datagram.Reset()
	datagram.Write(pkt.TransportHeader().Slice())
	pkt.Data().ReadTo(datagram, true)
	g.receiveUDP(pkt.NetworkProtocolNumber, addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort), datagram.Bytes())
	return true
}

// datagramBuffers are those handleUDP puts a datagram together in, whose parts the stack may hold apart.
var datagramBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// receiveUDP queues a copy of the payload of datagram, which it does not keep, a valid one from client to target, on the session of client, starting the session and its flow if none is live.
func (g *gateway) receiveUDP(netProto tcpip.NetworkProtocolNumber, client, target netip.AddrPort, datagram header.UDP) {
	d := capture.NewDatagram(datagram.Payload(), target)
	receive(g, &g.udp, client, d, "udp", target, client, func(c *capture.Session, routes *routeCache) (net.Conn, []byte) {
		quoted := quote(netProto, header.UDPProtocolNumber, client.Addr(), target.Addr(), datagram)
		reply := udpReply{session: c, routes: routes, netProto: netProto, client: client, direct: g.udpWriter, hash: flowHash(quoted), stacked: new(atomic.Bool)}
		conn := &capture.PacketConn{Session: c, Client: client, Target: target, WriteFrom: reply.writeFrom, SendICMP: reply.sendICMP}
		return conn, quoted
	})
}

// udpReply carries the datagrams of a UDP session back to its client, writing them to the device with direct, or into the stack without it, and those from the first over the MTU on, for it to fragment.
type udpReply struct {
	session  *capture.Session
	routes   *routeCache
	netProto tcpip.NetworkProtocolNumber
	client   netip.AddrPort
	direct   *udpWriter
	// hash is the flowHash of the datagrams of client, which picks the queue for those to it: the kernel sends the packets of a flow to the queue that last wrote one of it.
	hash uint32
	// stacked is set once a datagram went through the stack, which writes it later: those after it follow it there, or they would overtake it.
	stacked *atomic.Bool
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
	src = netip.AddrPortFrom(ip, src.Port())
	if c.direct != nil && !c.stacked.Load() {
		if c.direct.send(src, c.client, c.hash, b) {
			c.session.Touch()
			return len(b), nil
		}
		c.stacked.Store(true)
	}
	if err := c.writeThroughStack(b, src); err != nil {
		return 0, fmt.Errorf("stack: write udp from %v: %w", src, err)
	}
	return len(b), nil
}

// writeThroughStack has the stack send b to the client as a datagram from src, in fragments if it is over the MTU.
func (c udpReply) writeThroughStack(b []byte, src netip.AddrPort) error {
	e := writePacket(c.session, c.routes, c.netProto, header.UDPProtocolNumber, src.Addr(), c.client.Addr(), header.UDPMinimumSize, b, func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte) {
		udpHdr := header.UDP(hdr)
		length := uint16(pkt.Size())
		udpHdr.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: c.client.Port(), Length: length})
		udpHdr.SetChecksum(udpChecksum(udpHdr.CalculateChecksum(checksum.Combine(route.PseudoHeaderChecksum(header.UDPProtocolNumber, length), pkt.Data().Checksum()))))
	})
	if e != nil {
		return errors.New(e.String())
	}
	return nil
}
