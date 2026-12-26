package stack

import (
	"runtime"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// maxShards bounds how many goroutines injectors spread the stack's work on the packets it reads over.
const maxShards = 8

// shardQueueLen is how many packets wait for each shard before inject blocks.
const shardQueueLen = 256

// defaultShards is how many shards an injector takes: one a processor, up to maxShards.
func defaultShards() int { return min(runtime.GOMAXPROCS(0), maxShards) }

// injector hands packets to the stack from shards goroutines, each taking the packets of the flows that hash to it in order,
// so that the stack works on the packets of many flows on as many processors, where the goroutine reading the device worked on them alone.
// With one shard it hands them to the stack itself, and with inline those of any other protocol than TCP.
type injector struct {
	s      *stack.Stack
	ep     *channel.Endpoint
	shards []chan shardPacket
	inline bool
	done   sync.WaitGroup
}

type shardPacket struct {
	protocol tcpip.NetworkProtocolNumber
	pkt      *stack.PacketBuffer
	// syn is the connection a SYN asks for, nil for any other packet.
	syn *stack.TransportEndpointID
}

// newInjector returns an injector for s, whose link is ep.
func newInjector(s *stack.Stack, ep *channel.Endpoint, shards int, inline bool) *injector {
	in := &injector{s: s, ep: ep, inline: inline}
	if shards <= 1 {
		return in
	}
	in.shards = make([]chan shardPacket, shards)
	for i := range in.shards {
		queue := make(chan shardPacket, shardQueueLen)
		in.shards[i] = queue
		in.done.Go(func() {
			for p := range queue {
				in.deliver(p)
			}
		})
	}
	return in
}

// inject hands the stack a copy of packet, an IP packet, which it may do after returning.
func (in *injector) inject(packet []byte) {
	var protocol tcpip.NetworkProtocolNumber
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		protocol = header.IPv4ProtocolNumber
	case header.IPv6Version:
		protocol = header.IPv6ProtocolNumber
	default:
		return
	}
	// The headers get a view of their own: the stack copies the view that holds them as it reads them while it holds them, which would copy up to 64 KiB of data with them.
	headers := headersLen(packet)
	data := buffer.MakeWithData(packet[:headers])
	if headers < len(packet) {
		data.Append(buffer.NewViewWithData(packet[headers:]))
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: data})
	if len(in.shards) == 0 || in.inline && !isTCP(packet) {
		in.deliver(shardPacket{protocol, pkt, synOf(packet)})
		return
	}
	in.shards[flowHash(packet)%uint32(len(in.shards))] <- shardPacket{protocol, pkt, synOf(packet)}
}

// headersLen returns how many bytes the IP header at the start of packet and the TCP or UDP one behind it take, or all of a packet too short for what they say.
func headersLen(packet []byte) int {
	n := header.IPv6MinimumSize
	var transport uint8
	switch {
	case header.IPVersion(packet) == header.IPv4Version && len(packet) >= header.IPv4MinimumSize:
		n, transport = int(header.IPv4(packet).HeaderLength()), header.IPv4(packet).Protocol()
	case header.IPVersion(packet) == header.IPv6Version && len(packet) >= header.IPv6MinimumSize:
		transport = header.IPv6(packet).NextHeader()
	}
	switch tcpip.TransportProtocolNumber(transport) {
	case header.TCPProtocolNumber:
		if len(packet) >= n+header.TCPMinimumSize {
			n += max(int(header.TCP(packet[n:]).DataOffset()), header.TCPMinimumSize)
		}
	case header.UDPProtocolNumber:
		n += header.UDPMinimumSize
	}
	return min(n, len(packet))
}

// isTCP reports whether packet, an IP packet, is a TCP segment; one behind IPv6 extension headers is not.
func isTCP(packet []byte) bool {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		return len(packet) >= header.IPv4MinimumSize && header.IPv4(packet).Protocol() == uint8(header.TCPProtocolNumber)
	case header.IPv6Version:
		return len(packet) >= header.IPv6MinimumSize && header.IPv6(packet).NextHeader() == uint8(header.TCPProtocolNumber)
	}
	return false
}

// deliver hands p to the stack, and lets go of it.
func (in *injector) deliver(p shardPacket) {
	if p.syn != nil {
		endTimeWait(in.s, p.protocol, *p.syn)
	}
	in.ep.InjectInbound(p.protocol, p.pkt)
	p.pkt.DecRef()
}

// close has the stack take the packets still queued, and returns once it did; inject must not be called after.
func (in *injector) close() {
	for _, queue := range in.shards {
		close(queue)
	}
	in.done.Wait()
}

// flowHash hashes the flow of packet, FNV-1a: a TCP segment by its addresses and ports; a UDP datagram by its source address and port,
// as a UDP session takes every datagram from one client's address and port, whatever its destination; any other packet by its addresses and protocol.
// A fragment of a datagram past the first, which carries no ports, or one behind IPv6 extension headers, goes by its addresses and protocol too.
func flowHash(packet []byte) uint32 {
	src, dst, transport, ports, ok := flowOf(packet)
	if !ok {
		return 0
	}
	return hashFlow(src, dst, transport, ports)
}

// answerHash is the flowHash of the packets packet answers, whose addresses and ports are the other way around.
func answerHash(packet []byte) uint32 {
	src, dst, transport, ports, ok := flowOf(packet)
	if !ok {
		return 0
	}
	if ports != nil {
		ports = []byte{ports[2], ports[3], ports[0], ports[1]}
	}
	return hashFlow(dst, src, transport, ports)
}

// flowOf returns the addresses, the protocol and the ports of packet, nil for one that carries none, and false for one that is no IP packet.
func flowOf(packet []byte) (src, dst []byte, transport uint8, ports []byte, ok bool) {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if len(packet) < header.IPv4MinimumSize {
			return nil, nil, 0, nil, false
		}
		src, dst, transport = packet[12:16], packet[16:20], ip.Protocol()
		if hl := int(ip.HeaderLength()); !ip.More() && ip.FragmentOffset() == 0 && hl >= header.IPv4MinimumSize && len(packet) >= hl+4 {
			ports = packet[hl : hl+4]
		}
	case header.IPv6Version:
		if len(packet) < header.IPv6MinimumSize {
			return nil, nil, 0, nil, false
		}
		src, dst, transport = packet[8:24], packet[24:40], header.IPv6(packet).NextHeader()
		if len(packet) >= header.IPv6MinimumSize+4 {
			ports = packet[header.IPv6MinimumSize : header.IPv6MinimumSize+4]
		}
	default:
		return nil, nil, 0, nil, false
	}
	return src, dst, transport, ports, true
}

// hashFlow is flowHash of the packets with these addresses, protocol and ports.
func hashFlow(src, dst []byte, transport uint8, ports []byte) uint32 {
	switch tcpip.TransportProtocolNumber(transport) {
	case header.TCPProtocolNumber:
	case header.UDPProtocolNumber:
		if ports != nil {
			dst, ports = nil, ports[:2]
		}
	default:
		ports = nil
	}
	h := uint32(2166136261)
	for _, part := range [][]byte{src, dst, {transport}, ports} {
		for _, b := range part {
			h = (h ^ uint32(b)) * 16777619
		}
	}
	return h
}
