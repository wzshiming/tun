package stack

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// offset is the headroom kept in front of every packet, enough for the virtio-net header of Linux TUN offloads.
const offset = 16

// readPackets hands the packets of dev to the stack, but for those sys, unless nil, takes: it writes those it rewrites back to dev with write, in batches.
// The TCP segments of a flow read together reach the stack merged, as coalesceTCP merges them.
// A write that fails loses its batch, which logf reports once for the failures in a row.
// With queues, those of dev when it carries virtio-net headers, it reads the packets of each whole instead, as readVnet does;
// a dev that reads one packet at a time is read ahead of the stack, as readAhead does.
// A packet that udp takes, told whether its checksums are checked, does not reach the stack, nor does it wait for another goroutine.
// The stack works on the packets of different flows in up to shards goroutines, as injector has it, which are done once it returns.
func readPackets(dev wgtun.Device, queues []*os.File, s *stack.Stack, ep *channel.Endpoint, shards int, udp func(packet []byte, checked bool) bool, sys *systemTCP, local func(netip.Addr) bool, write func([][]byte) error, logf func(format string, args ...any)) error {
	in := newInjector(s, ep, shards)
	defer in.close()
	inject := func(checked bool) func([]byte) {
		return func(packet []byte) {
			if !udp(packet, checked) {
				in.inject(packet)
			}
		}
	}
	if len(queues) > 0 {
		return readQueues(queues, inject(true), sys, logf)
	}
	h := &packetHandler{inject: inject(false), sys: sys, local: local, write: write, logf: logf}
	if dev.BatchSize() == 1 {
		return readAhead(dev, readAheadSlots, h)
	}
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	sizes := make([]int, len(bufs))
	for {
		n, err := dev.Read(bufs, sizes, offset)
		for i := range n {
			h.add(bufs[i], sizes[i])
		}
		h.flush()
		// ErrTooManySegments comes with the segments that fit; only the rest of the GSO packet is lost.
		if err != nil && !errors.Is(err, wgtun.ErrTooManySegments) {
			return err
		}
	}
}

// readAheadSlots is how many packets readAhead reads ahead of the stack.
const readAheadSlots = 64

// readAhead reads dev, which reads one packet at a time, into slots buffers in a goroutine of its own, while h takes the packets read before, all of those read by then at once:
// the device's reads go on while the stack takes a packet, and the stack takes the segments of a flow that came in the meantime as one.
func readAhead(dev wgtun.Device, slots int, h *packetHandler) error {
	type read struct {
		buf  []byte
		size int
	}
	free := make(chan []byte, slots)
	for range slots {
		free <- make([]byte, offset+65535)
	}
	full := make(chan read, slots)
	readErr := make(chan error, 1)
	go func() {
		bufs, sizes := make([][]byte, 1), make([]int, 1)
		for {
			bufs[0] = <-free
			n, err := dev.Read(bufs, sizes, offset)
			if n == 1 {
				full <- read{bufs[0], sizes[0]}
			} else {
				free <- bufs[0]
			}
			if err != nil && !errors.Is(err, wgtun.ErrTooManySegments) {
				readErr <- err
				close(full)
				return
			}
		}
	}()
	taken := make([][]byte, 0, slots)
	for {
		r, ok := <-full
		for ok {
			h.add(r.buf, r.size)
			taken = append(taken, r.buf)
			select {
			case r, ok = <-full:
				continue
			default:
			}
			break
		}
		h.flush()
		for _, buf := range taken {
			free <- buf
		}
		taken = taken[:0]
		if !ok {
			return <-readErr
		}
	}
}

// packetHandler hands the packets read from the device to the stack, a batch at a time, but for those sys, unless nil, takes and those toTheMachine, which it writes back to the device with write.
type packetHandler struct {
	inject  func(packet []byte)
	sys     *systemTCP
	local   func(netip.Addr) bool
	write   func([][]byte) error
	logf    func(format string, args ...any)
	failing bool
	out     [][]byte
	stack   [][]byte
}

// add takes the packet of size bytes at offset in buf, whose capacity is offset+65535 bytes, into the batch.
func (h *packetHandler) add(buf []byte, size int) {
	packet := buf[offset : offset+size]
	if toTheMachine(packet, h.local) {
		fillTransportChecksum(packet)
		h.out = append(h.out, buf[:offset+size])
		return
	}
	if h.sys != nil {
		switch h.sys.route(packet, false) {
		case toDevice:
			h.out = append(h.out, buf[:offset+size])
			return
		case dropped:
			return
		}
	}
	h.stack = append(h.stack, packet)
}

// toTheMachine reports whether packet goes to the machine itself: to an address local reports as the device's own,
// unless local is nil, or from an address to that same address. macOS routes the address of a point-to-point interface
// through the interface, so what the machine sends to the address of the TUN comes out of the TUN: a connection to a
// socket bound there, the answer to one that left from there, or that of a transparent proxy, which pf gives the
// source of the destination it redirected. Linux and Windows deliver it to the machine's own sockets. Written back to
// the device, it reaches them on macOS too, so that it does on every system.
func toTheMachine(packet []byte, local func(netip.Addr) bool) bool {
	var src, dst netip.Addr
	switch {
	case len(packet) >= header.IPv4MinimumSize && packet[0]>>4 == 4:
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
	case len(packet) >= header.IPv6MinimumSize && packet[0]>>4 == 6:
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return false
	}
	if local != nil {
		return local(dst)
	}
	return src == dst
}

// fillTransportChecksum computes the TCP or UDP checksum of packet, an unfragmented IPv4 or IPv6 packet without
// extension headers, in place. macOS leaves it out of an IPv6 packet to an address of its own, routed through lo0,
// which checks no checksum; through the TUN, the kernel takes the packet written back for corrupted without it.
func fillTransportChecksum(packet []byte) {
	var proto tcpip.TransportProtocolNumber
	var src, dst tcpip.Address
	var payload []byte
	switch packet[0] >> 4 {
	case 4:
		ip := header.IPv4(packet)
		if !ip.IsValid(len(packet)) || ip.More() || ip.FragmentOffset() != 0 {
			return
		}
		proto, src, dst, payload = ip.TransportProtocol(), ip.SourceAddress(), ip.DestinationAddress(), packet[ip.HeaderLength():ip.TotalLength()]
	case 6:
		ip := header.IPv6(packet)
		if !ip.IsValid(len(packet)) {
			return
		}
		proto, src, dst, payload = tcpip.TransportProtocolNumber(ip.NextHeader()), ip.SourceAddress(), ip.DestinationAddress(), ip.Payload()
	default:
		return
	}
	xsum := header.PseudoHeaderChecksum(proto, src, dst, uint16(len(payload)))
	switch proto {
	case header.TCPProtocolNumber:
		if len(payload) < header.TCPMinimumSize {
			return
		}
		t := header.TCP(payload)
		t.SetChecksum(0)
		t.SetChecksum(^checksum.Checksum(payload, xsum))
	case header.UDPProtocolNumber:
		if len(payload) < header.UDPMinimumSize {
			return
		}
		u := header.UDP(payload)
		u.SetChecksum(0)
		if x := ^checksum.Checksum(payload, xsum); x != 0 {
			u.SetChecksum(x)
		} else {
			u.SetChecksum(0xffff)
		}
	}
}

// flush writes the packets of the batch for the device, and injects those for the stack, their TCP segments merged.
func (h *packetHandler) flush() {
	if len(h.out) > 0 {
		werr := h.write(h.out)
		if werr != nil && !h.failing {
			h.logf("failed to write %d packets back to the device, which are lost: %v", len(h.out), werr)
		}
		h.failing = werr != nil
		clear(h.out)
		h.out = h.out[:0]
	}
	if len(h.stack) > 1 {
		h.stack = coalesceTCP(h.stack)
	}
	for _, packet := range h.stack {
		h.inject(packet)
	}
	clear(h.stack)
	h.stack = h.stack[:0]
}

// readQueues reads each of queues as readVnet does, in a goroutine of its own, and returns the first error once all the reads ended:
// a read fails once the device closes, which ends Serve, so it closes the queues for the others to end too.
func readQueues(queues []*os.File, inject func(packet []byte), sys *systemTCP, logf func(format string, args ...any)) error {
	if len(queues) == 1 {
		return readVnet(queues[0], inject, sys, logf)
	}
	errs := make(chan error, len(queues))
	for _, q := range queues {
		go func() { errs <- readVnet(q, inject, sys, logf) }()
	}
	err := <-errs
	for _, q := range queues {
		q.Close()
	}
	for range len(queues) - 1 {
		<-errs
	}
	return err
}

// readVnet hands the packets of f, a Linux TUN that carries virtio-net headers, to the stack whole, but for those sys, unless nil, takes, which it writes back to f with their headers.
// A TCP packet the kernel left for it to segment, up to 64 KiB, goes to the stack as one segment, and one whose checksum the kernel left partial as validated, the kernel being where it came from;
// a UDP packet to segment is cut into its datagrams. A write that fails loses its packet, which logf reports once for the failures in a row.
func readVnet(f *os.File, inject func(packet []byte), sys *systemTCP, logf func(format string, args ...any)) error {
	buf := make([]byte, offset+65535)
	in := buf[offset-vnetHdrLen:]
	failing := false
	for {
		n, err := f.Read(in)
		if err != nil {
			return err
		}
		h, err := decodeVnetHdr(in[:n])
		if err != nil {
			continue
		}
		packet := in[vnetHdrLen:n]
		// The stack takes every transport checksum as checked: one the kernel left partial, it completes itself, one it says is valid it checked, and any other is checked here.
		validated := h.needsCsum() || h.flags&vnetFlagDataValid != 0
		switch h.gsoType &^ vnetGSOECN {
		case vnetGSONone, vnetGSOTCPv4, vnetGSOTCPv6:
		case vnetGSOUDPL4:
			if err := splitUDP(packet, int(h.gsoSize), inject); err != nil {
				logf("%v", err)
			}
			continue
		default:
			continue
		}
		if sys != nil {
			switch sys.route(packet, h.needsCsum()) {
			case toDevice:
				// The header stays that of the packet, whose headers kept their lengths.
				_, werr := f.Write(in[:n])
				if werr != nil && !failing {
					logf("failed to write a packet of the system's TCP to the device, which is lost: %v", werr)
				}
				failing = werr != nil
				continue
			case dropped:
				continue
			}
		}
		if !validated && !transportChecksumValid(packet) {
			continue
		}
		inject(packet)
	}
}

// writePackets writes the packets the stack sends to dev, in batches of those already queued, calling taken as it takes each from the queue of ep.
// A packet takes at most the link MTU, which the stack never exceeds, but a buffer has room for 65535 bytes past offset:
// a Linux TUN with offloads coalesces the segments of a flow in a batch into the first one's buffer, which it can only grow within its capacity, and the MTU may grow.
// A write that fails loses its batch, which logf reports once for the failures in a row, unless ctx ended, as the device is closed under the write then.
// With queues, those of dev when it carries virtio-net headers, a packet the stack leaves the kernel to segment or checksum, of up to 64 KiB, goes to a queue with its header, after the batch before it:
// with one queue, written here; with more, by the goroutine of the queue its flow hashes to, which keeps the packets of a flow in order.
func writePackets(ctx context.Context, dev wgtun.Device, queues []*os.File, ep *channel.Endpoint, taken func(), write func([][]byte) error, logf func(format string, args ...any)) {
	// The buffers are made as a batch first needs them: most stay far from filling one.
	var bufs [][]byte
	batch := make([][]byte, 0, dev.BatchSize())
	failing := false
	flush := func() {
		if len(batch) > 0 {
			err := write(batch)
			if err != nil && !failing && ctx.Err() == nil {
				logf("failed to write %d packets to the device, which are lost: %v", len(batch), err)
			}
			failing = err != nil
		}
		batch = batch[:0]
	}
	var qw *queueWriters
	if len(queues) > 0 {
		qw = newQueueWriters(ctx, queues, logf)
		defer qw.close()
	}
	for pkt := ep.ReadContext(ctx); pkt != nil; pkt = ep.ReadContext(ctx) {
		for pkt != nil {
			taken()
			if h, ok := vnetHdrOf(pkt); ok && qw != nil && pkt.Size() <= 65535 {
				flush()
				qw.write(h, pkt)
			} else if pkt.Size() <= int(ep.MTU()) {
				// A packet over the MTU would be cut short, so it is dropped instead.
				if len(batch) == len(bufs) {
					bufs = append(bufs, make([]byte, offset+65535))
				}
				buf := bufs[len(batch)]
				n := offset
				for _, view := range pkt.AsSlices() {
					n += copy(buf[n:], view)
				}
				batch = append(batch, buf[:n])
			}
			pkt.DecRef()
			if len(batch) == cap(batch) {
				break
			}
			pkt = ep.Read()
		}
		flush()
	}
}

// queueWritersDepth is how many packets wait for each queue's writer before writePackets does.
const queueWritersDepth = 16

// queueWriters writes packets with their virtio-net headers to the queues of a TUN: to its one queue at once, or, with more, from a goroutine of each queue, each taking the flows that hash to it in order.
// A write that fails loses its packet, which logf reports once for the failures in a row of a queue, unless ctx ended.
type queueWriters struct {
	ctx    context.Context
	logf   func(format string, args ...any)
	queues []*queueWriter
	done   sync.WaitGroup
}

type queueWriter struct {
	f    *os.File
	free chan []byte
	full chan []byte
	// made is how many buffers take made, up to what free holds.
	made    int
	failing bool
}

// take returns a buffer free to fill, making one while there are fewer than free holds, or waiting for one.
func (w *queueWriter) take() []byte {
	select {
	case b := <-w.free:
		return b
	default:
	}
	if w.made < cap(w.free) {
		w.made++
		return make([]byte, offset+65535)
	}
	return <-w.free
}

func newQueueWriters(ctx context.Context, queues []*os.File, logf func(format string, args ...any)) *queueWriters {
	qw := &queueWriters{ctx: ctx, logf: logf}
	depth := queueWritersDepth
	if len(queues) == 1 {
		depth = 1
	}
	for _, f := range queues {
		w := &queueWriter{f: f, free: make(chan []byte, depth), full: make(chan []byte, depth)}
		qw.queues = append(qw.queues, w)
		if len(queues) > 1 {
			qw.done.Go(func() {
				for b := range w.full {
					qw.send(w, b)
					w.free <- b[:cap(b)]
				}
			})
		}
	}
	return qw
}

// write writes pkt with its header h to the queue its flow hashes to, by its first bytes, which hold its IP header and its ports.
func (qw *queueWriters) write(h vnetHdr, pkt *stack.PacketBuffer) {
	w := qw.queues[0]
	if len(qw.queues) > 1 {
		var head [header.IPv6MinimumSize + 4]byte
		n := 0
		for _, view := range pkt.AsSlices() {
			if n += copy(head[n:], view); n == len(head) {
				break
			}
		}
		w = qw.queues[flowHash(head[:n])%uint32(len(qw.queues))]
	}
	buf := w.take()
	h.encode(buf[offset-vnetHdrLen:])
	n := offset
	for _, view := range pkt.AsSlices() {
		n += copy(buf[n:], view)
	}
	if len(qw.queues) == 1 {
		qw.send(w, buf[:n])
		w.free <- buf
		return
	}
	w.full <- buf[:n]
}

func (qw *queueWriters) send(w *queueWriter, b []byte) {
	_, err := w.f.Write(b[offset-vnetHdrLen:])
	if err != nil && !w.failing && qw.ctx.Err() == nil {
		qw.logf("failed to write a packet to the device, which is lost: %v", err)
	}
	w.failing = err != nil
}

// close returns once the writers wrote what they hold.
func (qw *queueWriters) close() {
	if len(qw.queues) > 1 {
		for _, w := range qw.queues {
			close(w.full)
		}
	}
	qw.done.Wait()
}

// drainEvents reads events until they end or stop closes, calling mtuUpdate for each EventMTUUpdate.
func drainEvents(events <-chan wgtun.Event, stop <-chan struct{}, mtuUpdate func()) {
	for {
		select {
		case e, ok := <-events:
			if !ok {
				return
			}
			if e == wgtun.EventMTUUpdate {
				mtuUpdate()
			}
		case <-stop:
			return
		}
	}
}
