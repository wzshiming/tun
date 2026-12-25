package stack

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
)

// directUDP hands the session of its client the datagram in packet, an IP packet read from the device, without the stack, which costs more than the rest of the datagram's way.
// It reports false for a packet it leaves to the stack, whose handleUDP does the same with the datagram in it, if any: whatever parseUDP does not take, every packet without a handler, which the stack refuses, and every packet but with StackSystem.
// It runs on the goroutine that read the packet, so the datagrams of a client reach their session in the order that goroutine read them.
func (g *gateway) directUDP(packet []byte, checked bool) bool {
	if g.handler == nil || g.udpWriter == nil {
		return false
	}
	netProto, client, target, datagram, ok := parseUDP(packet, checked)
	if !ok {
		return false
	}
	g.receiveUDP(netProto, client, target, datagram)
	return true
}

// parseUDP returns the datagram of packet, from its UDP header on, with the addresses it goes between.
// It reports false for anything but a whole and valid datagram from a unicast address to one or to that of the IPv4 broadcast, in a packet with neither IPv4 options nor IPv6 extension headers: the stack reassembles, drops or delivers the others.
// The UDP checksum is taken as valid if checked.
func parseUDP(packet []byte, checked bool) (netProto tcpip.NetworkProtocolNumber, client, target netip.AddrPort, datagram header.UDP, ok bool) {
	var src, dst netip.Addr
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if len(packet) < header.IPv4MinimumSize+header.UDPMinimumSize || ip.HeaderLength() != header.IPv4MinimumSize ||
			ip.Protocol() != uint8(header.UDPProtocolNumber) || ip.More() || ip.FragmentOffset() != 0 {
			return
		}
		size := int(ip.TotalLength())
		if size < header.IPv4MinimumSize+header.UDPMinimumSize || size > len(packet) || !ip.IsChecksumValid() {
			return
		}
		packet = packet[:size]
		netProto, src, dst = header.IPv4ProtocolNumber, netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		datagram = header.UDP(packet[header.IPv4MinimumSize:])
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if len(packet) < header.IPv6MinimumSize+header.UDPMinimumSize || ip.NextHeader() != uint8(header.UDPProtocolNumber) {
			return
		}
		size := header.IPv6MinimumSize + int(ip.PayloadLength())
		if size < header.IPv6MinimumSize+header.UDPMinimumSize || size > len(packet) {
			return
		}
		packet = packet[:size]
		netProto, src, dst = header.IPv6ProtocolNumber, netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		datagram = header.UDP(packet[header.IPv6MinimumSize:])
	default:
		return
	}
	if int(datagram.Length()) != len(datagram) || !isUnicast(src) || !isUnicast(dst) && dst != broadcast4 || !checked && !transportChecksumValid(packet) {
		return
	}
	return netProto, netip.AddrPortFrom(src, datagram.SourcePort()), netip.AddrPortFrom(dst, datagram.DestinationPort()), datagram, true
}

// broadcast4 is the address of the IPv4 broadcast, to which the stack delivers too.
var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// isUnicast reports whether a packet between ip and another such address is one the stack delivers whatever the addresses:
// it drops those of loopback addresses and of IPv4 ones mapped to IPv6, and most of those of multicast ones.
func isUnicast(ip netip.Addr) bool {
	return !ip.Is4In6() && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast())
}

// udpWriter writes datagrams to the device from the goroutine that sends them, without the stack.
type udpWriter struct {
	ctx context.Context
	ep  *channel.Endpoint
	// queues are those of a device that carries virtio-net headers, dev the device if it takes packets from any goroutine, and write writes to any other device.
	queues []*os.File
	dev    packetWriter
	write  func([][]byte) error
	logf   func(format string, args ...any)
	// id is the identification of the last IPv4 packet.
	id atomic.Uint32
	// failing is set while the writes fail, for logf to report the failures in a row once.
	failing atomic.Bool
	bufs    sync.Pool // of *[]byte, with offset bytes in front of the packet
}

// send sends payload from src to dst, of one IP family, in a packet of its own, and reports false, having sent nothing, for one over the MTU, which it leaves to the stack to fragment.
// With queues it goes to the one hash picks, which is to be the same for the datagrams of a session to keep them in order. A datagram whose write fails is lost, as writePackets has it.
func (w *udpWriter) send(src, dst netip.AddrPort, hash uint32, payload []byte) bool {
	ipLen := header.IPv6MinimumSize
	if src.Addr().Is4() {
		ipLen = header.IPv4MinimumSize
	}
	hdrLen := ipLen + header.UDPMinimumSize
	size := hdrLen + len(payload)
	if size > int(w.ep.MTU()) {
		return false
	}
	pooled, _ := w.bufs.Get().(*[]byte)
	if pooled == nil {
		pooled = new([]byte)
	}
	defer w.bufs.Put(pooled)
	if cap(*pooled) < offset+size {
		*pooled = make([]byte, offset+size)
	}
	buf := (*pooled)[:offset+size]
	packet := buf[offset:]

	udpLen := uint16(header.UDPMinimumSize + len(payload))
	udp := header.UDP(packet[ipLen:])
	var srcAddr, dstAddr tcpip.Address
	if ipLen == header.IPv4MinimumSize {
		srcAddr, dstAddr = tcpip.AddrFrom4(src.Addr().As4()), tcpip.AddrFrom4(dst.Addr().As4())
		ip := header.IPv4(packet)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(size),
			ID:          uint16(w.id.Add(1)),
			TTL:         64,
			Protocol:    uint8(header.UDPProtocolNumber),
			SrcAddr:     srcAddr,
			DstAddr:     dstAddr,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		srcAddr, dstAddr = tcpip.AddrFrom16(src.Addr().As16()), tcpip.AddrFrom16(dst.Addr().As16())
		header.IPv6(packet).Encode(&header.IPv6Fields{
			PayloadLength:     udpLen,
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           srcAddr,
			DstAddr:           dstAddr,
		})
	}
	udp.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: udpLen})
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcAddr, dstAddr, udpLen)
	copy(packet[hdrLen:], payload)

	var err error
	if len(w.queues) > 0 {
		// The kernel completes the checksum where the datagram leaves the machine, and spares it where it does not.
		udp.SetChecksum(xsum)
		h := vnetHdr{flags: vnetFlagNeedsCsum, hdrLen: uint16(hdrLen), csumStart: uint16(ipLen), csumOffset: udpChecksumOffset}
		h.encode(buf[offset-vnetHdrLen:])
		_, err = w.queues[hash%uint32(len(w.queues))].Write(buf[offset-vnetHdrLen:])
	} else {
		udp.SetChecksum(udpChecksum(checksum.Checksum(udp, xsum)))
		if w.dev != nil {
			err = w.dev.WritePacket([][]byte{packet})
		} else {
			err = w.write([][]byte{buf})
		}
	}
	logWriteFailure(w.ctx, &w.failing, w.logf, err)
	return true
}

// udpChecksumOffset is where the checksum is in a UDP header.
const udpChecksumOffset = 6

// udpChecksum returns the checksum of a datagram whose sum, of its pseudo header too, is xsum: a computed zero is sent as all ones, zero meaning no checksum.
func udpChecksum(xsum uint16) uint16 {
	if xsum == 0xffff {
		return xsum
	}
	return ^xsum
}
