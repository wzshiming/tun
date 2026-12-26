// Package stack terminates the IP packets of a TUN device in a gVisor netstack and hands the TCP connections, UDP flows and ICMP echo sessions it captures to a netflow.Handler, of package github.com/wzshiming/netflow, whose packages handler/tcp, handler/udp, handler/dns and handler/icmp serve them.
package stack

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
	"github.com/wzshiming/netflow/flowlog"
)

const nicID tcpip.NICID = 1

// Options is tun.Options, which converts to it, see there.
type Options struct {
	MTU               int
	AnswerTimeout     time.Duration
	KeepAliveIdle     time.Duration
	KeepAliveInterval time.Duration
	MaxICMPSessions   int
	MaxUDPSessions    int
	SessionQueueLen   int
	MaxTCPHandshakes  int
	LinkQueueLen      int
	Stack             Stack
	Addresses         []netip.Prefix
	// Local, if not nil, reports whether an address is one of the device's own: a packet read from the device to one is written back to it, see toTheMachine.
	Local  func(netip.Addr) bool
	Logger flowlog.Logger
}

// logf logs a line with o.Logger, or with log.Default if it is nil or a nil *log.Logger, as flowlog.OrDefault has it.
func (o Options) logf(format string, args ...any) {
	flowlog.OrDefault(o.Logger).Println(fmt.Sprintf(format, args...))
}

// positive returns n, or def unless n is positive.
func positive(n, def int) int {
	if n > 0 {
		return n
	}
	return def
}

func (o Options) sessionQueueLen() int {
	return positive(o.SessionQueueLen, 128)
}

func (o Options) maxTCPHandshakes() int {
	return positive(o.MaxTCPHandshakes, 2048)
}

func (o Options) linkQueueLen() int {
	return positive(o.LinkQueueLen, 1024)
}

func (o Options) answerTimeout() time.Duration {
	return cmp.Or(o.AnswerTimeout, 30*time.Second)
}

func (o Options) keepAliveIdle() time.Duration {
	return cmp.Or(o.KeepAliveIdle, 60*time.Second)
}

func (o Options) maxUDPSessions() int {
	return cmp.Or(o.MaxUDPSessions, 4096)
}

func (o Options) maxICMPSessions() int {
	return cmp.Or(o.MaxICMPSessions, 1024)
}

func (o Options) keepAliveInterval() time.Duration {
	return cmp.Or(o.KeepAliveInterval, 15*time.Second)
}

// Serve hands each TCP connection, UDP flow and ICMP echo session arriving on dev to handler until ctx ends or reading dev fails, and always closes dev.
// A nil handler refuses every flow: TCP with a reset, UDP with ICMP port unreachable, ICMP echo with silence.
// Before returning it closes the conns still accepted and waits for every ServeFlow to return.
func Serve(ctx context.Context, dev wgtun.Device, handler netflow.Handler, opts Options) error {
	switch opts.Stack {
	case "", StackGVisor, StackMixed, StackSystem:
	default:
		dev.Close()
		return fmt.Errorf("stack: unknown stack %q", opts.Stack)
	}
	opts.Logger = flowlog.OrDefault(opts.Logger)
	// The event goroutines of a native device block once its Events buffer is full.
	stopEvents := make(chan struct{})
	var drain sync.WaitGroup
	// The link MTU follows the device's, unless opts sets it; ep is there once the stack is.
	var link atomic.Pointer[channel.Endpoint]
	followMTU := func() {
		if ep := link.Load(); ep != nil && opts.MTU == 0 {
			if mtu, err := dev.MTU(); err == nil && mtu > 0 {
				ep.SetMTU(uint32(mtu))
			}
		}
	}
	drain.Go(func() { drainEvents(dev.Events(), stopEvents, followMTU) })
	defer drain.Wait()
	defer close(stopEvents)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	g := &gateway{
		ctx:               runCtx,
		handler:           handler,
		logf:              opts.logf,
		logger:            opts.Logger,
		answerTimeout:     opts.answerTimeout(),
		keepAliveIdle:     opts.keepAliveIdle(),
		keepAliveInterval: opts.keepAliveInterval(),
		udp:               capture.Sessions[netip.AddrPort, struct{}]{Max: opts.maxUDPSessions(), QueueLen: opts.sessionQueueLen()},
		icmp:              capture.Sessions[icmpKey, struct{}]{Max: opts.maxICMPSessions(), QueueLen: opts.sessionQueueLen()},
	}
	// A Linux TUN with offloads carries packets of up to 64 KiB both ways, which the stack reads and writes whole, on each of its queues.
	queues := vnetQueuesOf(dev)
	// Both pumps, the flows of the system's TCP and those that send datagrams write to dev, one at a time.
	var writeMu sync.Mutex
	write := func(bufs [][]byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := dev.Write(bufs, offset)
		return err
	}
	s, ep, err := g.newStack(dev, queues, write, opts)
	if err != nil {
		dev.Close()
		return err
	}
	link.Store(ep)
	// An update of the MTU between newStack reading it and now went by.
	followMTU()

	if opts.Stack == StackSystem {
		g.udpWriter = &udpWriter{ctx: runCtx, ep: ep, queues: queues, write: write, logf: opts.logf}
		g.udpWriter.dev, _ = deviceAs[packetWriter](dev)
	}
	var sys *systemTCP
	if opts.Stack == StackMixed || opts.Stack == StackSystem {
		if sys, err = newSystemTCP(g, opts.Addresses, opts.maxTCPHandshakes(), write); err != nil {
			s.Destroy()
			dev.Close()
			return err
		}
	}

	readErr := make(chan error, 1)
	var pumps sync.WaitGroup
	pumps.Go(func() {
		readErr <- readPackets(dev, queues, s, ep, defaultShards(), g.directUDP, sys, opts.Local, write, opts.logf)
	})
	pumps.Go(func() { writePackets(runCtx, dev, queues, ep, g.room.taken, write, opts.logf) })
	select {
	case <-ctx.Done():
	case err = <-readErr:
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	} else {
		err = fmt.Errorf("stack: read packets: %w", err)
	}

	// No flow starts once the pumps are gone; without the NIC a late handshake fails at once, and Close aborts every endpoint, waking a ServeFlow blocked on its conn.
	cancel()
	dev.Close()
	pumps.Wait()
	g.stop()
	if sys != nil {
		sys.stop()
	}
	s.RemoveNIC(nicID)
	s.Close()
	g.abortUntilDrained(s)
	s.Wait()
	return err
}

var (
	reabortInterval = 100 * time.Millisecond
	reaborted       = func() {} // test hook, called after each re-abort round
)

// abortUntilDrained waits for every flow, re-aborting the stack's endpoints meanwhile: a handshake that found its route before RemoveNIC can register after Close took its snapshot.
func (g *gateway) abortUntilDrained(s *stack.Stack) {
	drained := make(chan struct{})
	go func() {
		g.flows.Wait()
		close(drained)
	}()
	ticker := time.NewTicker(reabortInterval)
	defer ticker.Stop()
	for {
		select {
		case <-drained:
			return
		case <-ticker.C:
			for _, e := range s.RegisteredEndpoints() {
				e.Abort()
			}
			reaborted()
		}
	}
}

// gateway hands the flows the stack captures to its handler and counts them so Serve can wait for them.
type gateway struct {
	ctx     context.Context
	handler netflow.Handler
	// logf is Options.logf, and logger Options.Logger.
	logf   func(format string, args ...any)
	logger flowlog.Logger
	s      *stack.Stack
	// room is that of the link's queue.
	room *linkRoom
	// answerTimeout is Options.AnswerTimeout with its default, read once.
	answerTimeout time.Duration
	// keepAliveIdle and keepAliveInterval are Options.KeepAliveIdle and Options.KeepAliveInterval with their defaults, read once.
	keepAliveIdle, keepAliveInterval time.Duration

	mu      sync.Mutex
	stopped bool
	flows   sync.WaitGroup
	udp     capture.Sessions[netip.AddrPort, struct{}] // by client endpoint
	// udpWriter writes the datagrams of the udp sessions to their clients, nil without StackSystem, whose UDP alone passes the stack by.
	udpWriter *udpWriter
	// forwarder hands the TCP connections to forwardTCP, and syns keeps the SYNs of those it has in flight.
	forwarder *tcp.Forwarder
	syns      synQuotes
	icmp      capture.Sessions[icmpKey, struct{}]
}

// start counts a new flow in; it reports false once Serve is shutting down.
func (g *gateway) start() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.stopped {
		g.flows.Add(1)
	}
	return !g.stopped
}

// stop refuses new flows and closes the live UDP and ICMP sessions, which have no endpoint for Close to abort.
func (g *gateway) stop() {
	g.mu.Lock()
	g.stopped = true
	g.mu.Unlock()
	g.udp.Stop()
	g.icmp.Stop()
}

// serve runs the handler on a flow counted in by start, rejecting it if left unanswered for answerTimeout, and ends the flow once it returns.
func (g *gateway) serve(f *capture.Flow) {
	defer g.flows.Done()
	capture.Serve(g.ctx, g.handler, f, g.answerTimeout, g.logger)
}

// newStack makes the stack of dev, which write writes packets to, each behind offset bytes of headroom; with queues, those of dev when it carries virtio-net headers, the stack's TCP sends segments of up to 64 KiB with a partial checksum, for the kernel to cut and complete.
func (g *gateway) newStack(dev wgtun.Device, queues []*os.File, write func([][]byte) error, opts Options) (_ *stack.Stack, _ *channel.Endpoint, err error) {
	mtu := opts.MTU
	if mtu == 0 {
		if mtu, err = dev.MTU(); err != nil {
			return nil, nil, fmt.Errorf("stack: device MTU: %w", err)
		}
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	})
	defer func() {
		if err != nil {
			s.Destroy()
		}
	}()
	sack := tcpip.TCPSACKEnabled(true)
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		return nil, nil, fmt.Errorf("stack: enable TCP SACK: %s", e)
	}
	// The receive buffer of a connection grows with its rate and round trip up to maxReceiveBuffer, past gVisor's 4 MiB:
	// a client a few milliseconds away fills that at a few hundred MB/s.
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultReceiveBufferSize, Max: maxReceiveBuffer}
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv); e != nil {
		return nil, nil, fmt.Errorf("stack: set the TCP receive buffer sizes: %s", e)
	}
	// The send buffer does not grow: the client is this machine, or one close by, and what a larger one holds only waits in memory, up to gVisor's 4 MiB a connection.
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: tcp.DefaultSendBufferSize, Max: tcp.DefaultSendBufferSize}
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd); e != nil {
		return nil, nil, fmt.Errorf("stack: set the TCP send buffer sizes: %s", e)
	}
	ep := channel.New(opts.linkQueueLen(), uint32(mtu), "")
	g.room = &linkRoom{ctx: g.ctx, size: opts.linkQueueLen()}
	datagrams := &datagramWriter{ctx: g.ctx, queues: queues, write: write, logf: g.logf}
	var link stack.LinkEndpoint
	if len(queues) > 0 {
		// readVnet checks the transport checksums the kernel does not.
		ep.LinkEPCapabilities |= stack.CapabilityRXChecksumOffload
		ep.SupportedGSOKind = stack.HostGSOSupported
		link = linkEndpoint{ep, g.room, datagrams}
	} else {
		// Without the kernel to cut them, the stack's TCP builds the segments of up to 64 KiB of data at once, each within the MTU, which writePackets writes in one batch, or directEndpoint one by one.
		ep.SupportedGSOKind = stack.GVisorGSOSupported
		link = linkEndpoint{ep, g.room, datagrams}
		if w, ok := deviceAs[packetWriter](dev); ok {
			link = directEndpoint{ep, g.ctx, w, g.logf, new(atomic.Bool)}
		}
	}
	if e := s.CreateNIC(nicID, link); e != nil {
		return nil, nil, fmt.Errorf("stack: create NIC: %s", e)
	}
	if e := s.SetPromiscuousMode(nicID, true); e != nil {
		return nil, nil, fmt.Errorf("stack: enable promiscuous mode: %s", e)
	}
	if e := s.SetSpoofing(nicID, true); e != nil {
		return nil, nil, fmt.Errorf("stack: enable spoofing: %s", e)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	g.s = s
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, g.handleICMP)
	s.SetTransportProtocolHandler(icmp.ProtocolNumber6, g.handleICMP)
	g.forwarder = tcp.NewForwarder(s, 0, opts.maxTCPHandshakes(), g.forwardTCP)
	g.syns.max = opts.maxTCPHandshakes()
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, g.handleTCP)
	// Without a handler UDP finds no endpoint, which the stack answers with ICMP port unreachable.
	if g.handler != nil {
		s.SetTransportProtocolHandler(udp.ProtocolNumber, g.handleUDP)
	}
	return s, ep, nil
}

// maxReceiveBuffer is the most a TCP connection's receive buffer grows to.
const maxReceiveBuffer = 8 << 20

// linkEndpoint is a channel endpoint whose GSO packets take up to 64 KiB, as the kernel cuts them, where channel's own take 32,
// and which waits for room in its queue for the packets that find it full, where channel's own drops them.
// The packets of any other protocol than TCP it has datagrams write, unless nil.
type linkEndpoint struct {
	*channel.Endpoint
	room      *linkRoom
	datagrams *datagramWriter
}

func (linkEndpoint) GSOMaxSize() uint32 { return 1<<16 - 1 }

// WritePackets queues pkts for the device, waiting for room while the queue is full, until the stack ends.
func (e linkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	// The packets of a call are of one flow.
	if e.datagrams != nil && pkts.Len() > 0 && !isTCP(pkts.AsSlice()[0].NetworkHeader().Slice()) {
		for _, pkt := range pkts.AsSlice() {
			// A packet over the MTU would not fit, so it is dropped, as writePackets drops it.
			if pkt.Size() <= int(e.MTU()) {
				e.datagrams.send(pkt)
			}
		}
		return pkts.Len(), nil
	}
	queued, err := e.Endpoint.WritePackets(pkts)
	for err == nil && queued < pkts.Len() {
		if !e.room.wait(e.Endpoint) {
			break
		}
		var rest stack.PacketBufferList
		for _, pkt := range pkts.AsSlice()[queued:] {
			rest.PushBack(pkt)
		}
		var n int
		n, err = e.Endpoint.WritePackets(rest)
		queued += n
	}
	return queued, err
}

// linkRoom has the writers of a link queue of size packets that is full wait for room, until ctx ends.
type linkRoom struct {
	ctx  context.Context
	size int
	// waiting tells that more is not nil.
	waiting atomic.Bool
	mu      sync.Mutex
	more    chan struct{} // closed as a packet is taken, nil while none waits
}

// wait waits until a packet was taken from the queue of ep, unless it has room by now, and reports false once ctx ends.
func (r *linkRoom) wait(ep *channel.Endpoint) bool {
	r.mu.Lock()
	if r.more == nil {
		r.more = make(chan struct{})
		r.waiting.Store(true)
	}
	more := r.more
	r.mu.Unlock()
	// A packet taken before waiting was set told no one.
	if ep.NumQueued() < r.size {
		return r.ctx.Err() == nil
	}
	select {
	case <-more:
		return true
	case <-r.ctx.Done():
		return false
	}
}

// taken tells those that wait that a packet was taken from the queue.
func (r *linkRoom) taken() {
	if r == nil || !r.waiting.Load() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.more != nil {
		close(r.more)
		r.more = nil
		r.waiting.Store(false)
	}
}

func addrPort(addr tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(addr.AsSlice())
	return netip.AddrPortFrom(ip, port)
}
