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
// With one shard it hands them to the stack itself.
type injector struct {
	s      *stack.Stack
	ep     *channel.Endpoint
	shards []chan shardPacket
	done   sync.WaitGroup
}

type shardPacket struct {
	protocol tcpip.NetworkProtocolNumber
	pkt      *stack.PacketBuffer
	// syn is the connection a SYN asks for, nil for any other packet.
	syn *stack.TransportEndpointID
}

// newInjector returns an injector for s, whose link is ep.
func newInjector(s *stack.Stack, ep *channel.Endpoint, shards int) *injector {
	in := &injector{s: s, ep: ep}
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
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	if len(in.shards) == 0 {
		in.deliver(shardPacket{protocol, pkt, synOf(packet)})
		return
	}
	in.shards[flowHash(packet)%uint32(len(in.shards))] <- shardPacket{protocol, pkt, synOf(packet)}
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
	var src, dst []byte
	var transport uint8
	var ports []byte
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if len(packet) < header.IPv4MinimumSize {
			return 0
		}
		src, dst, transport = packet[12:16], packet[16:20], ip.Protocol()
		if hl := int(ip.HeaderLength()); !ip.More() && ip.FragmentOffset() == 0 && hl >= header.IPv4MinimumSize && len(packet) >= hl+4 {
			ports = packet[hl : hl+4]
		}
	case header.IPv6Version:
		if len(packet) < header.IPv6MinimumSize {
			return 0
		}
		src, dst, transport = packet[8:24], packet[24:40], header.IPv6(packet).NextHeader()
		if len(packet) >= header.IPv6MinimumSize+4 {
			ports = packet[header.IPv6MinimumSize : header.IPv6MinimumSize+4]
		}
	default:
		return 0
	}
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
