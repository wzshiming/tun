package stack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// quote returns a packet of transProto from client to target whose IP header and transport, from its header on, are those given, as an ICMP error about it quotes it: cut so the error fits in the 576 bytes every IPv4 host takes, or the 1280 of IPv6.
func quote(netProto tcpip.NetworkProtocolNumber, transProto tcpip.TransportProtocolNumber, client, target netip.Addr, transport []byte) []byte {
	var b []byte
	if netProto == header.IPv4ProtocolNumber {
		b = make([]byte, header.IPv4MinimumSize, header.IPv4MinimumSize+len(transport))
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(min(header.IPv4MinimumSize+len(transport), 0xffff)),
			TTL:         64,
			Protocol:    uint8(transProto),
			SrcAddr:     tcpip.AddrFrom4(client.Unmap().As4()),
			DstAddr:     tcpip.AddrFrom4(target.Unmap().As4()),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		b = make([]byte, header.IPv6MinimumSize, header.IPv6MinimumSize+len(transport))
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(min(len(transport), 0xffff)),
			TransportProtocol: transProto,
			HopLimit:          64,
			SrcAddr:           tcpip.AddrFrom16(client.As16()),
			DstAddr:           tcpip.AddrFrom16(target.As16()),
		})
	}
	return cutQuote(netProto, append(b, transport...))
}

// cutQuote cuts packet, as an ICMP error of netProto quotes it, to what fits in the 576 bytes every IPv4 host takes, or the 1280 of IPv6.
func cutQuote(netProto tcpip.NetworkProtocolNumber, packet []byte) []byte {
	if netProto == header.IPv4ProtocolNumber {
		return packet[:min(len(packet), 576-header.IPv4MinimumSize-header.ICMPv4MinimumSize)]
	}
	return packet[:min(len(packet), header.IPv6MinimumMTU-header.IPv6MinimumSize-header.ICMPv6MinimumSize)]
}

// udpHeader returns the header of a datagram from port src to port dst with no payload, and no checksum.
func udpHeader(src, dst uint16) []byte {
	b := make([]byte, header.UDPMinimumSize)
	header.UDP(b).Encode(&header.UDPFields{SrcPort: src, DstPort: dst, Length: header.UDPMinimumSize})
	return b
}

// writeICMPError sends dst the ICMP error e from src, about quoted, a packet dst sent as quote returns it, over a route from routes, and touches c, if not nil, once it is sent.
func writeICMPError(c *capture.Session, routes *routeCache, netProto tcpip.NetworkProtocolNumber, src, dst netip.Addr, e netflow.ICMPError, quoted []byte) error {
	typ, code, rest, ok := e.ICMPv6()
	transProto := header.ICMPv6ProtocolNumber
	if netProto == header.IPv4ProtocolNumber {
		typ, code, rest, ok = e.ICMPv4()
		transProto = header.ICMPv4ProtocolNumber
	}
	if !ok {
		return fmt.Errorf("stack: write icmp from %v: %v: %w", src, e, errors.ErrUnsupported)
	}
	// Both families' error header is 8 bytes: type, code, checksum and the rest of the header, the MTU of a packet too big.
	te := writePacket(c, routes, netProto, transProto, src, dst, header.ICMPv4MinimumSize, quoted, func(route *stack.Route, pkt *stack.PacketBuffer, hdr []byte) {
		hdr[0], hdr[1] = typ, code
		binary.BigEndian.PutUint32(hdr[4:], rest)
		binary.BigEndian.PutUint16(hdr[2:], icmpChecksum(netProto, route, pkt, hdr))
	})
	if te != nil {
		return fmt.Errorf("stack: write icmp from %v: %s", src, te)
	}
	return nil
}
