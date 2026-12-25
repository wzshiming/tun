package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"

	"github.com/wzshiming/tun/internal/peer"
)

// Stack chooses what terminates the flows Serve captures.
type Stack string

const (
	// StackGVisor terminates every flow in the gVisor netstack; it is what the empty Stack means.
	StackGVisor Stack = "gvisor"
	// StackMixed hands TCP to the TCP of the system and terminates UDP and ICMP in the gVisor netstack.
	StackMixed Stack = "mixed"
	// StackSystem hands TCP to the TCP of the system, as StackMixed does, hands UDP to its sessions directly, as directUDP has it, and leaves the rest, ICMP too, to the gVisor netstack.
	StackSystem Stack = "system"
)

var (
	// listenSystemTCP opens the listener of a family's system TCP; tests swap it for one of their client stack.
	listenSystemTCP = func(addr netip.AddrPort) (net.Listener, error) {
		lc := net.ListenConfig{Control: systemListenControl}
		return lc.Listen(context.Background(), "tcp", addr.String())
	}
	// systemLinger is how long the port of a connection the system served stays taken once its flow is over, so the last segments of its close,
	// and the TIME-WAIT of the system's socket, pass before another connection takes the port.
	systemLinger = 2 * time.Minute
	// systemAcceptTimeout bounds the wait for the system to complete the handshake of an accepted connection.
	systemAcceptTimeout = 10 * time.Second
)

// systemPorts are the ports a family hands out to the connections it serves, as the source port of the fake peer.
const (
	systemPortFirst = 1024
	systemPortCount = 65536 - systemPortFirst
)

// systemTCP serves the TCP connections of the families it holds with the TCP of the system: it rewrites each connection of a client into one from a fake peer, an address of the device's subnet,
// to a listener of its own on the device's address, and the system's segments back. The device routes the fake peer, so the system sends its segments back through it.
// The SYN of a connection waits until the handler answers its flow: accepting it passes the SYN on to the system, refusing it answers the client as gVisor would.
type systemTCP struct {
	g *gateway
	// write writes packets, each behind offset bytes of headroom, to the device.
	write func(bufs [][]byte) error
	// fams holds the IPv4 family at 0 and the IPv6 one at 1, nil for a family it leaves to gVisor.
	fams       [2]*systemFamily
	maxPending int
	accepting  sync.WaitGroup

	mu      sync.Mutex
	stopped bool
	pending int
	flows   map[systemKey]*systemFlow
	full    bool // a family ran out of ports, which is logged once until one is free again
}

type systemKey struct{ client, target netip.AddrPort }

// systemFamily is the system TCP of one IP family: the listener on the device's address and the connections from the fake peer to it, by the peer's port.
type systemFamily struct {
	netProto       tcpip.NetworkProtocolNumber
	self, peer     tcpip.Address
	selfIP, peerIP netip.Addr
	port           uint16 // the listener's
	ln             net.Listener
	byPort         map[uint16]*systemFlow
	next           uint16
}

// systemFlow is a TCP connection the system serves, once its handler accepts it.
type systemFlow struct {
	key  systemKey
	fam  *systemFamily
	port uint16
	// syn is the client's latest SYN, from its IP header on.
	syn []byte
	// pending is set until the flow is answered, forward once its segments pass to the system, waiting while accept waits for the system's conn, ended once the flow is over.
	pending, forward, waiting, ended bool
	conns                            chan net.Conn
	conn                             net.Conn
	timer                            *time.Timer
}

// newSystemTCP opens a listener on the address of each family of addresses whose subnet holds another address, the fake peer; it fails if none does.
// A family the system cannot listen on, IPv6 on a host without it, is left to gVisor as one without a peer is, and logged; it fails if every family failed to.
func newSystemTCP(g *gateway, addresses []netip.Prefix, maxPending int, write func([][]byte) error) (*systemTCP, error) {
	m := &systemTCP{g: g, write: write, maxPending: maxPending, flows: map[systemKey]*systemFlow{}}
	var listenErrs []error
	for _, p := range addresses {
		self := p.Addr().Unmap()
		i, netProto := 0, header.IPv4ProtocolNumber
		if self.Is6() {
			i, netProto = 1, header.IPv6ProtocolNumber
		}
		peerIP := peer.Of(netip.PrefixFrom(self, p.Bits()))
		if m.fams[i] != nil || !peerIP.IsValid() {
			continue
		}
		ln, err := listenSystemTCP(netip.AddrPortFrom(self, 0))
		if err != nil {
			listenErrs = append(listenErrs, fmt.Errorf("stack: listen for the system's TCP on %v: %w", self, err))
			continue
		}
		lp, err := netip.ParseAddrPort(ln.Addr().String())
		if err != nil {
			ln.Close()
			m.stop()
			return nil, fmt.Errorf("stack: listener address of the system's TCP: %w", err)
		}
		fam := &systemFamily{
			netProto: netProto,
			self:     tcpip.AddrFromSlice(self.AsSlice()), peer: tcpip.AddrFromSlice(peerIP.AsSlice()),
			selfIP: self, peerIP: peerIP,
			port: lp.Port(), ln: ln, byPort: map[uint16]*systemFlow{},
		}
		m.fams[i] = fam
		m.accepting.Go(func() { m.acceptLoop(fam) })
	}
	if m.fams[0] == nil && m.fams[1] == nil {
		if len(listenErrs) != 0 {
			m.stop()
			return nil, errors.Join(listenErrs...)
		}
		return nil, fmt.Errorf("stack: the system's TCP needs an address whose subnet holds another address, got %v", addresses)
	}
	for _, err := range listenErrs {
		m.g.logf("%v; gVisor serves the TCP of its family", err)
	}
	return m, nil
}

// stop closes the listeners and the conns of the flows, waking their handlers, and refuses new connections.
func (m *systemTCP) stop() {
	m.mu.Lock()
	m.stopped = true
	var conns []net.Conn
	for _, f := range m.flows {
		if f.conn != nil {
			conns = append(conns, f.conn)
		}
	}
	for _, fam := range m.fams {
		if fam == nil {
			continue
		}
		for _, f := range fam.byPort {
			if f.timer != nil {
				f.timer.Stop()
			}
		}
	}
	m.mu.Unlock()
	for _, fam := range m.fams {
		if fam != nil {
			fam.ln.Close()
		}
	}
	m.accepting.Wait()
	for _, c := range conns {
		c.Close()
	}
}

// acceptLoop hands each conn of fam's listener to the flow of its peer port that waits for it, and closes any other.
func (m *systemTCP) acceptLoop(fam *systemFamily) {
	for {
		c, err := fam.ln.Accept()
		if err != nil {
			return
		}
		remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		m.mu.Lock()
		f := fam.byPort[remote.Port()]
		ok := !m.stopped && remote.Addr().Unmap() == fam.peerIP && f != nil && f.waiting
		if ok {
			f.waiting, f.conn = false, c
			f.conns <- c
		}
		m.mu.Unlock()
		if !ok {
			c.Close()
		}
	}
}

type systemVerdict int

const (
	// toStack leaves the packet to the gVisor netstack.
	toStack systemVerdict = iota
	// toDevice has the packet, rewritten in place, written back to the device.
	toDevice
	// dropped has the packet go no further.
	dropped
)

// route decides what becomes of packet, a packet read from the device: a TCP segment of a family it holds is rewritten in place for the system or back to the client, or it starts a flow, or is dropped.
// partial says the TCP checksum of packet is the partial one the kernel completes, the sum of the pseudo-header alone, which the ports do not enter.
func (m *systemTCP) route(packet []byte, partial bool) systemVerdict {
	var (
		fam      *systemFamily
		segment  header.TCP
		src, dst tcpip.Address
		ip4      header.IPv4
		ip6      header.IPv6
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip4 = header.IPv4(packet)
		if fam = m.fams[0]; fam == nil || !ip4.IsValid(len(packet)) || ip4.TransportProtocol() != header.TCPProtocolNumber {
			return toStack
		}
		// A fragment of a connection the system serves would reach gVisor's TCP, which knows nothing of it.
		if ip4.More() || ip4.FragmentOffset() != 0 {
			return dropped
		}
		segment, src, dst = header.TCP(ip4.Payload()), ip4.SourceAddress(), ip4.DestinationAddress()
	case header.IPv6Version:
		ip6 = header.IPv6(packet)
		// TCP behind an extension header is left to gVisor.
		if fam = m.fams[1]; fam == nil || !ip6.IsValid(len(packet)) || tcpip.TransportProtocolNumber(ip6.NextHeader()) != header.TCPProtocolNumber {
			return toStack
		}
		segment, src, dst = header.TCP(ip6.Payload()), ip6.SourceAddress(), ip6.DestinationAddress()
	default:
		return toStack
	}
	if len(segment) < header.TCPMinimumSize || int(segment.DataOffset()) < header.TCPMinimumSize || int(segment.DataOffset()) > len(segment) {
		return dropped
	}
	setSrc := func(a tcpip.Address) {
		segment.UpdateChecksumPseudoHeaderAddress(src, a, !partial)
		if ip4 != nil {
			ip4.SetSourceAddressWithChecksumUpdate(a)
		} else {
			ip6.SetSourceAddress(a)
		}
	}
	setDst := func(a tcpip.Address) {
		segment.UpdateChecksumPseudoHeaderAddress(dst, a, !partial)
		if ip4 != nil {
			ip4.SetDestinationAddressWithChecksumUpdate(a)
		} else {
			ip6.SetDestinationAddress(a)
		}
	}

	// A segment of the system to a fake peer goes back to the client of its flow.
	if dst == fam.peer && src == fam.self && segment.SourcePort() == fam.port {
		m.mu.Lock()
		f := fam.byPort[segment.DestinationPort()]
		m.mu.Unlock()
		if f == nil {
			return dropped
		}
		setSrc(addrOf(f.key.target.Addr()))
		setDst(addrOf(f.key.client.Addr()))
		setPorts(segment, f.key.target.Port(), f.key.client.Port(), partial)
		return toDevice
	}

	key := systemKey{client: addrPort(src, segment.SourcePort()), target: addrPort(dst, segment.DestinationPort())}
	flags := segment.Flags()
	syn := flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn
	m.mu.Lock()
	f := m.flows[key]
	if f != nil && f.ended && syn {
		// The client opens the connection anew; the old one keeps its port until it lingered.
		delete(m.flows, key)
		f = nil
	}
	if f == nil {
		var reset bool
		if syn {
			reset = m.open(key, fam, completed(packet, partial))
		} else {
			reset = flags&header.TCPFlagRst == 0
		}
		m.mu.Unlock()
		if reset {
			m.reset(packet)
		}
		return dropped
	}
	if !f.forward {
		if syn {
			f.syn = completed(packet, partial)
		}
		m.mu.Unlock()
		return dropped
	}
	port := f.port
	m.mu.Unlock()
	setSrc(fam.peer)
	setDst(fam.self)
	setPorts(segment, port, fam.port, partial)
	return toDevice
}

// setPorts sets the ports of segment, updating its checksum unless partial, as the ports do not enter a partial one.
func setPorts(segment header.TCP, src, dst uint16, partial bool) {
	if partial {
		segment.SetSourcePort(src)
		segment.SetDestinationPort(dst)
		return
	}
	segment.SetSourcePortWithChecksumUpdate(src)
	segment.SetDestinationPortWithChecksumUpdate(dst)
}

// completed returns a copy of packet, a TCP segment from its IP header on, with its checksum completed if partial; the SYNs a flow keeps are, as they go on to the system or into an ICMP error alone.
func completed(packet []byte, partial bool) []byte {
	packet = bytes.Clone(packet)
	if !partial {
		return packet
	}
	var segment header.TCP
	var src, dst tcpip.Address
	if header.IPVersion(packet) == header.IPv4Version {
		ip := header.IPv4(packet)
		segment, src, dst = ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	} else {
		ip := header.IPv6(packet)
		segment, src, dst = ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	}
	segment.SetChecksum(0)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(segment)))
	segment.SetChecksum(^checksum.Checksum(segment, xsum))
	return packet
}

// open starts the flow of a connection the client opens with syn, with m.mu held; it reports whether the client is to be reset instead.
// A SYN beyond the limit of the connections in flight is dropped, as gVisor's forwarder drops it.
func (m *systemTCP) open(key systemKey, fam *systemFamily, syn []byte) (reset bool) {
	if m.stopped || m.g.handler == nil {
		return true
	}
	if m.pending >= m.maxPending {
		return false
	}
	port, ok := fam.alloc()
	if !ok {
		if !m.full {
			m.full = true
			m.g.logf("%s -> tcp %s: reset, all %d ports of the system's TCP are taken", key.client, key.target, systemPortCount)
		}
		return true
	}
	m.full = false
	if !m.g.start() {
		return true
	}
	f := &systemFlow{key: key, fam: fam, port: port, syn: syn, pending: true, conns: make(chan net.Conn, 1)}
	m.flows[key], fam.byPort[port] = f, f
	m.pending++
	go m.serve(f)
	return false
}

// alloc returns a free port of fam, the next one after the last it handed out.
func (fam *systemFamily) alloc() (uint16, bool) {
	if len(fam.byPort) >= systemPortCount {
		return 0, false
	}
	for {
		port := systemPortFirst + fam.next%systemPortCount
		fam.next = (fam.next + 1) % systemPortCount
		if _, taken := fam.byPort[port]; !taken {
			return port, true
		}
	}
}

// serve runs the handler on the flow of f, counted in by start.
func (m *systemTCP) serve(f *systemFlow) {
	defer m.end(f)
	target, client := f.key.target, f.key.client
	m.g.serve(capture.NewFlow("tcp", target, client,
		func() (net.Conn, error) { return m.accept(f) },
		capture.Refuse{
			Reject: func() {
				if syn := m.answer(f, false); syn != nil {
					m.reset(syn)
				}
			},
			Drop: func() { m.answer(f, false) },
			RejectICMP: func(e netflow.ICMPError) {
				syn := m.answer(f, false)
				if syn == nil {
					return
				}
				// The route is looked up for this one error, a cache done with caches nothing.
				err := writeICMPError(nil, &routeCache{s: m.g.s, done: true}, f.fam.netProto, target.Addr(), client.Addr(), e, cutQuote(f.fam.netProto, syn))
				if err != nil {
					m.g.logf("%s -> tcp %s: failed to refuse with %v, reset it: %v", client, target, e, err)
					m.reset(syn)
				}
			},
		},
	))
}

// answer ends the wait of f for its handler's answer and returns its client's SYN; refusing it frees its port at once, while accepting it passes its segments on to the system.
// It returns nil once Serve is stopping, which ends the flow all the same.
func (m *systemTCP) answer(f *systemFlow, accept bool) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f.pending {
		f.pending = false
		m.pending--
	}
	if !accept {
		m.forget(f)
	} else if !m.stopped {
		f.forward, f.waiting = true, true
	}
	if m.stopped {
		return nil
	}
	return f.syn
}

// forget removes f from the tables, with m.mu held.
func (m *systemTCP) forget(f *systemFlow) {
	if m.flows[f.key] == f {
		delete(m.flows, f.key)
	}
	if f.fam.byPort[f.port] == f {
		delete(f.fam.byPort, f.port)
	}
}

// end lets the port of a flow whose segments passed to the system linger before it is freed, once the flow is over.
func (m *systemTCP) end(f *systemFlow) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !f.forward || m.stopped {
		m.forget(f)
		return
	}
	f.ended, f.waiting = true, false
	f.timer = time.AfterFunc(systemLinger, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.forget(f)
	})
}

// accept passes the client's SYN on to the system and returns the conn the system accepts, which stands for the client's connection.
func (m *systemTCP) accept(f *systemFlow) (net.Conn, error) {
	syn := m.answer(f, true)
	if syn == nil {
		return nil, errors.New("stack: accept tcp: Serve is stopping")
	}
	packet := make([]byte, offset+len(syn))
	copy(packet[offset:], syn)
	if m.route(packet[offset:], false) == toDevice {
		if err := m.write([][]byte{packet}); err != nil {
			m.g.logf("%s -> tcp %s: failed to pass the SYN on to the system: %v", f.key.client, f.key.target, err)
		}
	}
	timer := time.NewTimer(systemAcceptTimeout)
	defer timer.Stop()
	var c net.Conn
	select {
	case c = <-f.conns:
	case <-timer.C:
	case <-m.g.ctx.Done():
	}
	if c == nil {
		m.mu.Lock()
		// The conn may have come as the wait ended.
		select {
		case c = <-f.conns:
		default:
			f.waiting = false
		}
		m.mu.Unlock()
	}
	if c == nil {
		m.g.logf("%s -> tcp %s: failed to accept: the system did not complete the handshake", f.key.client, f.key.target)
		m.reset(syn)
		return nil, errors.New("stack: accept tcp: the system did not complete the handshake")
	}
	if tc, ok := c.(*net.TCPConn); ok {
		// The probe count stays at gVisor's default of 9, as for its own conns.
		tc.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: m.g.keepAliveIdle, Interval: m.g.keepAliveInterval, Count: 9})
	}
	return &systemConn{Conn: c, local: net.TCPAddrFromAddrPort(f.key.target), remote: net.TCPAddrFromAddrPort(f.key.client)}, nil
}

// reset sends the client of packet, a TCP segment it sent, the RST that refuses it, unless packet is a RST itself.
func (m *systemTCP) reset(packet []byte) {
	if rst := tcpReset(packet); rst != nil {
		if err := m.write([][]byte{rst}); err != nil {
			m.g.logf("failed to reset a TCP connection: %v", err)
		}
	}
}

// tcpReset returns the RST that answers packet, a TCP segment from its IP header on, behind offset bytes of headroom, or nil if packet is a RST.
func tcpReset(packet []byte) []byte {
	var (
		segment  header.TCP
		src, dst tcpip.Address
		v4       bool
	)
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ip := header.IPv4(packet)
		segment, src, dst, v4 = header.TCP(ip.Payload()), ip.SourceAddress(), ip.DestinationAddress(), true
	case header.IPv6Version:
		ip := header.IPv6(packet)
		segment, src, dst = header.TCP(ip.Payload()), ip.SourceAddress(), ip.DestinationAddress()
	}
	if len(segment) < header.TCPMinimumSize || segment.Flags()&header.TCPFlagRst != 0 {
		return nil
	}
	// RFC 9293 3.10.7.1: a segment with ACK takes a RST at its acknowledgment number, any other an RST that acknowledges it.
	fields := header.TCPFields{SrcPort: segment.DestinationPort(), DstPort: segment.SourcePort(), DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagRst}
	if segment.Flags()&header.TCPFlagAck != 0 {
		fields.SeqNum = segment.AckNumber()
	} else {
		n := uint32(max(0, len(segment)-int(segment.DataOffset())))
		if segment.Flags()&header.TCPFlagSyn != 0 {
			n++
		}
		if segment.Flags()&header.TCPFlagFin != 0 {
			n++
		}
		fields.AckNum, fields.Flags = segment.SequenceNumber()+n, header.TCPFlagRst|header.TCPFlagAck
	}
	ipLen := header.IPv6MinimumSize
	if v4 {
		ipLen = header.IPv4MinimumSize
	}
	buf := make([]byte, offset+ipLen+header.TCPMinimumSize)
	rst := buf[offset:]
	if v4 {
		ip := header.IPv4(rst)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(rst)), Flags: header.IPv4FlagDontFragment, TTL: 64,
			Protocol: uint8(header.TCPProtocolNumber), SrcAddr: dst, DstAddr: src,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(rst).Encode(&header.IPv6Fields{
			PayloadLength: header.TCPMinimumSize, TransportProtocol: header.TCPProtocolNumber, HopLimit: 64, SrcAddr: dst, DstAddr: src,
		})
	}
	out := header.TCP(rst[ipLen:])
	out.Encode(&fields)
	out.SetChecksum(^out.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, dst, src, header.TCPMinimumSize)))
	return buf
}

// addrOf returns ip as gVisor takes it.
func addrOf(ip netip.Addr) tcpip.Address { return tcpip.AddrFromSlice(ip.AsSlice()) }

// systemConn is the system's conn of a connection, which stands for the client's: its addresses are those of the flow, its target's the local one.
type systemConn struct {
	net.Conn
	local, remote net.Addr
}

func (c *systemConn) LocalAddr() net.Addr  { return c.local }
func (c *systemConn) RemoteAddr() net.Addr { return c.remote }

// RelayConn returns the conn of the system, which the reads, the writes and the deadlines go to: what relays the flow, as the TCP handler of netflow, copies between it and another socket without a trip through this process where the system can.
func (c *systemConn) RelayConn() net.Conn { return c.Conn }

// CloseWrite sends the client a FIN.
func (c *systemConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Reset closes the conn with a RST, where the system's conn can.
func (c *systemConn) Reset() error {
	if l, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		l.SetLinger(0)
	}
	return c.Conn.Close()
}
