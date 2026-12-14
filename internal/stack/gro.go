package stack

import (
	"bytes"
	"math/bits"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// groWindow is how many packets back coalesceTCP looks for the segment a segment continues.
const groWindow = 8

// coalesceTCP merges each TCP segment of packets that continues the one before it of its flow into that one, in place, as the kernel's GRO does, and returns the packets left, in their order.
// A packet must have room to grow to 65535 bytes within its capacity. The stack then takes a run of segments as one, which costs it about as much as each of them did.
// A merged segment's checksum is that of the segments it took, made from their checksums and headers alone: it is right only if theirs were, which the stack checks as it would have theirs.
func coalesceTCP(packets [][]byte) [][]byte {
	out := packets[:0]
	for _, p := range packets {
		merged := false
		if seg, ok := groSegmentOf(p); ok {
			for k := len(out) - 1; k >= 0 && k >= len(out)-groWindow; k-- {
				head, ok := groSegmentOf(out[k])
				if !ok || !head.sameFlow(seg) {
					continue
				}
				if head.continuedBy(seg) {
					out[k] = head.append(seg)
					merged = true
				}
				// A segment of the flow that it does not continue ends the run, which keeps the flow in order.
				break
			}
		}
		if !merged {
			out = append(out, p)
		}
	}
	return out
}

// groSegment is a TCP segment, of a packet without IP options or extension headers, nor a fragment, that coalesceTCP may merge.
type groSegment struct {
	packet []byte
	ipLen  int
	tcp    header.TCP
}

func groSegmentOf(packet []byte) (groSegment, bool) {
	var ipLen int
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if len(packet) < header.IPv4MinimumSize || ip.HeaderLength() != header.IPv4MinimumSize || int(ip.TotalLength()) != len(packet) ||
			ip.Protocol() != uint8(header.TCPProtocolNumber) || ip.More() || ip.FragmentOffset() != 0 {
			return groSegment{}, false
		}
		ipLen = header.IPv4MinimumSize
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if len(packet) < header.IPv6MinimumSize || int(ip.PayloadLength()) != len(packet)-header.IPv6MinimumSize || ip.NextHeader() != uint8(header.TCPProtocolNumber) {
			return groSegment{}, false
		}
		ipLen = header.IPv6MinimumSize
	default:
		return groSegment{}, false
	}
	tcp := header.TCP(packet[ipLen:])
	if len(tcp) < header.TCPMinimumSize {
		return groSegment{}, false
	}
	if off := int(tcp.DataOffset()); off < header.TCPMinimumSize || off > len(tcp) {
		return groSegment{}, false
	}
	return groSegment{packet: packet, ipLen: ipLen, tcp: tcp}, true
}

func (s groSegment) payloadLen() int { return len(s.tcp) - int(s.tcp.DataOffset()) }

// sameFlow reports whether s and t go between the same ends.
func (s groSegment) sameFlow(t groSegment) bool {
	if s.ipLen != t.ipLen || s.tcp.SourcePort() != t.tcp.SourcePort() || s.tcp.DestinationPort() != t.tcp.DestinationPort() {
		return false
	}
	if s.ipLen == header.IPv4MinimumSize {
		return bytes.Equal(s.packet[12:20], t.packet[12:20])
	}
	return bytes.Equal(s.packet[8:40], t.packet[8:40])
}

// continuedBy reports whether t, of the flow of s, carries the data right after that of s, with the same headers but for the lengths and the IPv4 identification and checksums, and s ends no run:
// s carries data and only an ACK, t data, an ACK and maybe a PSH, and the two fit in 65535 bytes.
func (s groSegment) continuedBy(t groSegment) bool {
	if s.payloadLen() == 0 || t.payloadLen() == 0 || len(s.packet)+t.payloadLen() > 0xffff {
		return false
	}
	if s.tcp.Flags() != header.TCPFlagAck || t.tcp.Flags()&^header.TCPFlagPsh != header.TCPFlagAck {
		return false
	}
	if s.tcp.SequenceNumber()+uint32(s.payloadLen()) != t.tcp.SequenceNumber() || s.tcp.AckNumber() != t.tcp.AckNumber() ||
		s.tcp.WindowSize() != t.tcp.WindowSize() || s.tcp.UrgentPointer() != t.tcp.UrgentPointer() {
		return false
	}
	if !bytes.Equal(s.tcp[header.TCPMinimumSize:s.tcp.DataOffset()], t.tcp[header.TCPMinimumSize:t.tcp.DataOffset()]) {
		return false
	}
	if s.ipLen == header.IPv4MinimumSize {
		// TOS, flags and fragment offset, TTL and protocol.
		return s.packet[1] == t.packet[1] && s.packet[6] == t.packet[6] && s.packet[7] == t.packet[7] && s.packet[8] == t.packet[8] && s.packet[9] == t.packet[9]
	}
	// Version, traffic class and flow label, next header and hop limit.
	return bytes.Equal(s.packet[:4], t.packet[:4]) && s.packet[6] == t.packet[6] && s.packet[7] == t.packet[7]
}

// append appends the data of t to s, within the capacity of its packet, and returns the packet with its lengths, flags and checksums set.
func (s groSegment) append(t groSegment) []byte {
	sData, tData := s.dataSum(), t.dataSum()
	// Data that starts at an odd offset sums with its bytes swapped.
	if s.payloadLen()%2 == 1 {
		tData = bits.ReverseBytes16(tData)
	}
	packet := append(s.packet, t.tcp[t.tcp.DataOffset():]...)
	if s.ipLen == header.IPv4MinimumSize {
		ip := header.IPv4(packet)
		ip.SetTotalLength(uint16(len(packet)))
		ip.SetChecksum(0)
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(packet).SetPayloadLength(uint16(len(packet) - header.IPv6MinimumSize))
	}
	tcp := header.TCP(packet[s.ipLen:])
	tcp.SetFlags(uint8(tcp.Flags() | t.tcp.Flags()))
	tcp.SetChecksum(0)
	xsum := checksum.Checksum(tcp[:tcp.DataOffset()], s.pseudoSum(len(tcp)))
	tcp.SetChecksum(^checksum.Combine(xsum, checksum.Combine(sData, tData)))
	return packet
}

// dataSum is the sum of the data of s, worked out from its checksum: the sum of the pseudo-header, header and data of a right one is 0xffff.
func (s groSegment) dataSum() uint16 {
	return ^checksum.Checksum(s.tcp[:s.tcp.DataOffset()], s.pseudoSum(len(s.tcp)))
}

func (s groSegment) pseudoSum(length int) uint16 {
	if s.ipLen == header.IPv4MinimumSize {
		ip := header.IPv4(s.packet)
		return header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(length))
	}
	ip := header.IPv6(s.packet)
	return header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(length))
}
