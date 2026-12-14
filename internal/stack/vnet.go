package stack

import (
	"encoding/binary"
	"errors"
	"fmt"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// The virtio-net header a Linux TUN with IFF_VNET_HDR puts in front of every packet, struct virtio_net_hdr of linux/virtio_net.h.
const (
	vnetHdrLen = 10

	vnetFlagNeedsCsum = 1
	vnetFlagDataValid = 2

	vnetGSONone  = 0
	vnetGSOTCPv4 = 1
	vnetGSOUDPL4 = 5
	vnetGSOTCPv6 = 4
	vnetGSOECN   = 0x80
)

// vnetHdr is a virtio-net header: a packet whose checksum the kernel or the stack is to complete, needsCsum, and a TCP or UDP packet it is to segment, gsoType other than vnetGSONone.
type vnetHdr struct {
	flags      uint8
	gsoType    uint8
	hdrLen     uint16
	gsoSize    uint16
	csumStart  uint16
	csumOffset uint16
}

func (h vnetHdr) needsCsum() bool { return h.flags&vnetFlagNeedsCsum != 0 }

// decodeVnetHdr reads the header at the start of b, in the byte order of the host, which is little-endian on every architecture Linux TUN offloads are used with.
func decodeVnetHdr(b []byte) (vnetHdr, error) {
	if len(b) < vnetHdrLen {
		return vnetHdr{}, errors.New("stack: short virtio-net header")
	}
	return vnetHdr{
		flags:      b[0],
		gsoType:    b[1],
		hdrLen:     binary.LittleEndian.Uint16(b[2:]),
		gsoSize:    binary.LittleEndian.Uint16(b[4:]),
		csumStart:  binary.LittleEndian.Uint16(b[6:]),
		csumOffset: binary.LittleEndian.Uint16(b[8:]),
	}, nil
}

func (h vnetHdr) encode(b []byte) {
	b[0], b[1] = h.flags, h.gsoType
	binary.LittleEndian.PutUint16(b[2:], h.hdrLen)
	binary.LittleEndian.PutUint16(b[4:], h.gsoSize)
	binary.LittleEndian.PutUint16(b[6:], h.csumStart)
	binary.LittleEndian.PutUint16(b[8:], h.csumOffset)
}

// vnetHdrOf returns the header that hands pkt, which the stack sent, to the kernel: its TCP checksum partial and its segments to cut, as gVisor's fdbased endpoint writes it.
// It reports false for a packet the stack completed itself, which needs no header but an empty one, its segments cut too.
func vnetHdrOf(pkt *stack.PacketBuffer) (vnetHdr, bool) {
	gso := pkt.GSOOptions
	if gso.Type != stack.GSOTCPv4 && gso.Type != stack.GSOTCPv6 {
		return vnetHdr{}, false
	}
	h := vnetHdr{hdrLen: uint16(pkt.HeaderSize())}
	if gso.NeedsCsum {
		h.flags = vnetFlagNeedsCsum
		h.csumStart, h.csumOffset = gso.L3HdrLen, gso.CsumOffset
	}
	if pkt.Data().Size() > int(gso.MSS) {
		h.gsoType = vnetGSOTCPv4
		if gso.Type == stack.GSOTCPv6 {
			h.gsoType = vnetGSOTCPv6
		}
		h.gsoSize = gso.MSS
	}
	return h, true
}

// splitUDP calls deliver with each datagram of packet, a UDP packet the kernel segments at gsoSize bytes of payload, built in a buffer of its own: each takes the IP and UDP headers of packet with its lengths,
// and an IPv4 header checksum of its own; the UDP checksum stays the partial one of packet, which the stack takes as validated.
func splitUDP(packet []byte, gsoSize int, deliver func([]byte)) error {
	var ipLen int
	v4 := header.IPVersion(packet) == header.IPv4Version
	switch {
	case v4 && len(packet) >= header.IPv4MinimumSize:
		ipLen = int(header.IPv4(packet).HeaderLength())
	case !v4 && len(packet) >= header.IPv6MinimumSize:
		ipLen = header.IPv6MinimumSize
		if header.IPv6(packet).NextHeader() != uint8(header.UDPProtocolNumber) {
			return errors.New("stack: UDP segmentation of a packet with IPv6 extension headers")
		}
	default:
		return errors.New("stack: UDP segmentation of a packet that is neither IPv4 nor IPv6")
	}
	hdrLen := ipLen + header.UDPMinimumSize
	if gsoSize <= 0 || len(packet) < hdrLen {
		return fmt.Errorf("stack: UDP segmentation of a %d-byte packet at %d bytes", len(packet), gsoSize)
	}
	payload := packet[hdrLen:]
	buf := make([]byte, hdrLen+gsoSize)
	for len(payload) > 0 {
		n := min(gsoSize, len(payload))
		seg := buf[:hdrLen+n]
		copy(seg, packet[:hdrLen])
		copy(seg[hdrLen:], payload[:n])
		payload = payload[n:]
		if v4 {
			ip := header.IPv4(seg)
			ip.SetTotalLength(uint16(len(seg)))
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
		} else {
			header.IPv6(seg).SetPayloadLength(uint16(len(seg) - ipLen))
		}
		header.UDP(seg[ipLen:]).SetLength(uint16(header.UDPMinimumSize + n))
		deliver(seg)
	}
	return nil
}

// transportChecksumValid reports whether the TCP or UDP checksum of packet is right, or packet is neither, nor checkable alone: a fragment, or behind an IPv6 extension header.
func transportChecksumValid(packet []byte) bool {
	var (
		transport tcpip.TransportProtocolNumber
		payload   []byte
		src, dst  tcpip.Address
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if !ip.IsValid(len(packet)) || ip.More() || ip.FragmentOffset() != 0 {
			return true
		}
		transport, payload, src, dst = ip.TransportProtocol(), ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if !ip.IsValid(len(packet)) {
			return true
		}
		transport, payload, src, dst = tcpip.TransportProtocolNumber(ip.NextHeader()), ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	default:
		return true
	}
	switch transport {
	case header.TCPProtocolNumber:
		if len(payload) < header.TCPMinimumSize {
			return false
		}
	case header.UDPProtocolNumber:
		if len(payload) < header.UDPMinimumSize {
			return false
		}
		// An IPv4 datagram may go without a checksum.
		if header.UDP(payload).Checksum() == 0 && header.IPVersion(packet) == header.IPv4Version {
			return true
		}
	default:
		return true
	}
	xsum := header.PseudoHeaderChecksum(transport, src, dst, uint16(len(payload)))
	return checksum.Checksum(payload, xsum) == 0xffff
}
