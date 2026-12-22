package stack

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// handleTCP runs on the packet goroutine for every TCP packet no endpoint takes, and hands it to the forwarder.
// It keeps each SYN until forwardTCP completes its request, so that an ICMP error refusing the connection can quote it, the sequence number the client checks included.
func (g *gateway) handleTCP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	tcpHdr := header.TCP(pkt.TransportHeader().Slice())
	if len(tcpHdr) < header.TCPMinimumSize || tcpHdr.Flags()&(header.TCPFlagSyn|header.TCPFlagAck) != header.TCPFlagSyn {
		return g.forwarder.HandlePacket(id, pkt)
	}
	g.syns.put(id, cutQuote(pkt.NetworkProtocolNumber, append(bytes.Clone(pkt.NetworkHeader().Slice()), tcpHdr...)))
	if !g.forwarder.HandlePacket(id, pkt) {
		g.syns.delete(id)
		return false
	}
	return true
}

// synOf returns the connection packet, an IP packet, asks for, or nil unless it is a SYN.
func synOf(packet []byte) *stack.TransportEndpointID {
	var src, dst tcpip.Address
	var segment header.TCP
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		if !ip.IsValid(len(packet)) || ip.TransportProtocol() != header.TCPProtocolNumber || ip.FragmentOffset() != 0 {
			return nil
		}
		src, dst, segment = ip.SourceAddress(), ip.DestinationAddress(), header.TCP(ip.Payload())
	case header.IPv6Version:
		ip := header.IPv6(packet)
		if !ip.IsValid(len(packet)) || tcpip.TransportProtocolNumber(ip.NextHeader()) != header.TCPProtocolNumber {
			return nil
		}
		src, dst, segment = ip.SourceAddress(), ip.DestinationAddress(), header.TCP(ip.Payload())
	}
	if len(segment) < header.TCPMinimumSize || segment.Flags()&(header.TCPFlagSyn|header.TCPFlagAck) != header.TCPFlagSyn {
		return nil
	}
	return &stack.TransportEndpointID{LocalAddress: dst, LocalPort: segment.DestinationPort(), RemoteAddress: src, RemotePort: segment.SourcePort()}
}

// endTimeWait ends the connection id if it is in TIME-WAIT, for the SYN of a new one from the same port to start it:
// gVisor hands such a SYN to an endpoint listening on the address, and drops it, unanswered for a minute, where a forwarder takes the connections instead.
// The client's system has forgotten the old connection by then, and no old segment lingers on the way from it.
// One whose data is not read yet stays until it is.
func endTimeWait(s *stack.Stack, protocol tcpip.NetworkProtocolNumber, id stack.TransportEndpointID) {
	ep, ok := s.FindTransportEndpoint(protocol, tcp.ProtocolNumber, id, nicID).(*tcp.Endpoint)
	if !ok || ep.EndpointState() != tcp.StateTimeWait {
		return
	}
	if unread, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err == nil && unread == 0 {
		ep.Abort()
	}
}

// synQuotes keeps the SYN of each TCP connection request in flight, from its IP header on, as an ICMP error quotes it.
// It keeps no more than max, the forwarder's limit of requests in flight, so the SYNs the forwarder drops at that limit cannot pile up; a request whose SYN is not kept is reset instead.
type synQuotes struct {
	max int
	mu  sync.Mutex
	m   map[stack.TransportEndpointID][]byte
}

// put keeps quoted, the SYN of id, in place of an earlier one of id, or if there is room.
func (q *synQuotes) put(id stack.TransportEndpointID, quoted []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, ok := q.m[id]; !ok && len(q.m) >= q.max {
		return
	}
	if q.m == nil {
		q.m = map[stack.TransportEndpointID][]byte{}
	}
	q.m[id] = quoted
}

func (q *synQuotes) get(id stack.TransportEndpointID) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.m[id]
}

func (q *synQuotes) delete(id stack.TransportEndpointID) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.m, id)
}

// forwardTCP serves a new connection on the forwarder's own goroutine; Accept completes the handshake, Reject resets the client, Drop answers it nothing, and RejectICMP sends it an ICMP error about its SYN.
func (g *gateway) forwardTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	// The SYN is forgotten once the request is out of flight, as a SYN arriving in between starts a request of its own.
	complete := func(reset bool) {
		r.Complete(reset)
		g.syns.delete(id)
	}
	if g.handler == nil || !g.start() {
		complete(true)
		return
	}
	target, client := addrPort(id.LocalAddress, id.LocalPort), addrPort(id.RemoteAddress, id.RemotePort)
	g.serve(capture.NewFlow("tcp", target, client,
		func() (net.Conn, error) {
			var wq waiter.Queue
			ep, e := r.CreateEndpoint(&wq)
			if e != nil {
				complete(true)
				g.logf("%s -> tcp %s: failed to accept: %s", client, target, e)
				return nil, fmt.Errorf("stack: accept tcp: %s", e)
			}
			complete(false)
			// The probe count stays gVisor's default of 9, and neither option can fail on a TCP endpoint.
			idle, interval := tcpip.KeepaliveIdleOption(g.keepAliveIdle), tcpip.KeepaliveIntervalOption(g.keepAliveInterval)
			ep.SetSockOpt(&idle)
			ep.SetSockOpt(&interval)
			ep.SocketOptions().SetKeepAlive(true)
			return gonet.NewTCPConn(&wq, lettingGo{ep}), nil
		},
		capture.Refuse{
			Reject: func() { complete(true) },
			Drop:   func() { complete(false) },
			RejectICMP: func(e netflow.ICMPError) {
				quoted := g.syns.get(id)
				if quoted == nil {
					complete(true)
					return
				}
				// The route is looked up for this one error, a cache done with caches nothing.
				err := writeICMPError(nil, &routeCache{s: g.s, done: true}, netProtoOf(client.Addr()), target.Addr(), client.Addr(), e, quoted)
				if err != nil {
					g.logf("%s -> tcp %s: failed to refuse with %v, reset it: %v", client, target, e, err)
				}
				complete(err != nil)
			},
		},
	))
}

// lettingGo is a TCP endpoint that keeps no reference to what was written to it: gVisor's keeps the last Payloader it copied from until the next write,
// and with it the writer's buffer, while the connection idles and for the minute of its TIME-WAIT.
type lettingGo struct{ tcpip.Endpoint }

func (e lettingGo) Write(p tcpip.Payloader, opts tcpip.WriteOptions) (int64, tcpip.Error) {
	held := &struct{ tcpip.Payloader }{p}
	defer func() { held.Payloader = nil }()
	return e.Endpoint.Write(held, opts)
}

// netProtoOf returns the IP of ip.
func netProtoOf(ip netip.Addr) tcpip.NetworkProtocolNumber {
	if ip.Unmap().Is4() {
		return header.IPv4ProtocolNumber
	}
	return header.IPv6ProtocolNumber
}
