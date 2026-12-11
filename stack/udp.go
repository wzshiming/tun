package stack

import (
	"fmt"
	"math"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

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
	receive(g, &g.udp, client, d, "udp", d.Target, client, func(c *capture.Session) net.Conn {
		return &udpConn{Session: c, s: g.s, netProto: pkt.NetworkProtocolNumber, target: d.Target, client: client}
	})
	return true
}

// udpConn is a UDP session: it reads the datagrams its client sends to any target and writes datagrams to its client from any source.
type udpConn struct {
	*capture.Session
	s              *stack.Stack
	netProto       tcpip.NetworkProtocolNumber
	target, client netip.AddrPort
}

// ReadFrom returns the next datagram and the destination the client sent it to; a closed session or a passed deadline fails it even with datagrams queued.
func (c *udpConn) ReadFrom(b []byte) (int, net.Addr, error) {
	d, err := c.Next()
	if err != nil {
		return 0, nil, err
	}
	return copy(b, d.Payload), net.UDPAddrFromAddrPort(d.Target), nil
}

func (c *udpConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

// WriteTo sends b to the client as a datagram from addr, a specified *net.UDPAddr of the client's IP family, an IPv4-mapped one counting as IPv4.
func (c *udpConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	src, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("stack: write udp from %v: not a *net.UDPAddr", addr)
	}
	return c.writeFrom(b, src.AddrPort())
}

func (c *udpConn) Write(b []byte) (int, error) {
	return c.writeFrom(b, c.target)
}

func (c *udpConn) writeFrom(b []byte, src netip.AddrPort) (int, error) {
	if c.Closed() {
		return 0, net.ErrClosed
	}
	ip, maxSize := src.Addr().Unmap(), 65527
	if ip.IsUnspecified() {
		return 0, fmt.Errorf("stack: write udp from unspecified address %v", src)
	}
	if c.netProto == header.IPv4ProtocolNumber {
		maxSize = 65507
		if !ip.Is4() {
			return 0, fmt.Errorf("stack: write udp from %v to IPv4 client %v", src, c.client)
		}
	} else if !ip.Is6() {
		return 0, fmt.Errorf("stack: write udp from %v to IPv6 client %v", src, c.client)
	}
	if len(b) > maxSize {
		return 0, fmt.Errorf("stack: write udp from %v: %d-byte datagram exceeds %d bytes", src, len(b), maxSize)
	}
	e := writePacket(c.Session, c.s, c.netProto, header.UDPProtocolNumber, ip, c.client.Addr(), header.UDPMinimumSize, b, func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte) {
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

func (c *udpConn) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(c.target) }
func (c *udpConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.client) }
