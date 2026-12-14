package stack

import (
	"context"
	"errors"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// offset is the headroom kept in front of every packet, enough for the virtio-net header of Linux TUN offloads.
const offset = 16

// readPackets hands the packets of dev to the stack, but for those sys, unless nil, takes: it writes those it rewrites back to dev with write, in batches.
// The TCP segments of a flow read together reach the stack merged, as coalesceTCP merges them.
// A write that fails loses its batch, which logf reports once for the failures in a row.
// With vnet, the file of dev when it carries virtio-net headers, it reads the packets whole instead, as readVnet does;
// a dev that reads one packet at a time is read ahead of the stack, as readAhead does.
func readPackets(dev wgtun.Device, vnet *os.File, ep *channel.Endpoint, sys *systemTCP, write func([][]byte) error, logf func(format string, args ...any)) error {
	if vnet != nil {
		return readVnet(vnet, ep, sys, logf)
	}
	h := &packetHandler{inject: func(packet []byte) { injectPacket(ep, packet) }, sys: sys, write: write, logf: logf}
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

// packetHandler hands the packets read from the device to the stack, a batch at a time, but for those sys, unless nil, takes, which it writes back to the device with write.
type packetHandler struct {
	inject  func(packet []byte)
	sys     *systemTCP
	write   func([][]byte) error
	logf    func(format string, args ...any)
	failing bool
	out     [][]byte
	stack   [][]byte
}

// add takes the packet of size bytes at offset in buf, whose capacity is offset+65535 bytes, into the batch.
func (h *packetHandler) add(buf []byte, size int) {
	packet := buf[offset : offset+size]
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

// flush writes the packets of the batch for the device, and injects those for the stack, their TCP segments merged.
func (h *packetHandler) flush() {
	if len(h.out) > 0 {
		werr := h.write(h.out)
		if werr != nil && !h.failing {
			h.logf("failed to write %d packets of the system's TCP to the device, which are lost: %v", len(h.out), werr)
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

// readVnet hands the packets of f, a Linux TUN that carries virtio-net headers, to the stack whole, but for those sys, unless nil, takes, which it writes back to f with their headers.
// A TCP packet the kernel left for it to segment, up to 64 KiB, goes to the stack as one segment, and one whose checksum the kernel left partial as validated, the kernel being where it came from;
// a UDP packet to segment is cut into its datagrams. A write that fails loses its packet, which logf reports once for the failures in a row.
func readVnet(f *os.File, ep *channel.Endpoint, sys *systemTCP, logf func(format string, args ...any)) error {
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
			if err := splitUDP(packet, int(h.gsoSize), func(seg []byte) { injectPacket(ep, seg) }); err != nil {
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
		injectPacket(ep, packet)
	}
}

func injectPacket(ep *channel.Endpoint, packet []byte) {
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
	ep.InjectInbound(protocol, pkt)
	pkt.DecRef()
}

// writePackets writes the packets the stack sends to dev, in batches of those already queued.
// A packet takes at most the link MTU, which the stack never exceeds, but a buffer has room for 65535 bytes past offset:
// a Linux TUN with offloads coalesces the segments of a flow in a batch into the first one's buffer, which it can only grow within its capacity, and the MTU may grow.
// A write that fails loses its batch, which logf reports once for the failures in a row, unless ctx ended, as the device is closed under the write then.
// With vnet, the file of dev when it carries virtio-net headers, a packet the stack leaves the kernel to segment or checksum, of up to 64 KiB, goes to vnet with its header, after the batch before it.
func writePackets(ctx context.Context, dev wgtun.Device, vnet *os.File, ep *channel.Endpoint, write func([][]byte) error, logf func(format string, args ...any)) {
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	batch := make([][]byte, 0, len(bufs))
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
	var whole []byte
	if vnet != nil {
		whole = make([]byte, offset+65535)
	}
	for pkt := ep.ReadContext(ctx); pkt != nil; pkt = ep.ReadContext(ctx) {
		for pkt != nil {
			if h, ok := vnetHdrOf(pkt); ok && vnet != nil && pkt.Size() <= len(whole)-offset {
				flush()
				h.encode(whole[offset-vnetHdrLen:])
				n := offset
				for _, view := range pkt.AsSlices() {
					n += copy(whole[n:], view)
				}
				_, err := vnet.Write(whole[offset-vnetHdrLen : n])
				if err != nil && !failing && ctx.Err() == nil {
					logf("failed to write a packet to the device, which is lost: %v", err)
				}
				failing = err != nil
			} else if buf := bufs[len(batch)]; pkt.Size() <= int(ep.MTU()) {
				// A packet over the MTU would be cut short, so it is dropped instead.
				n := offset
				for _, view := range pkt.AsSlices() {
					n += copy(buf[n:], view)
				}
				batch = append(batch, buf[:n])
			}
			pkt.DecRef()
			if len(batch) == len(bufs) {
				break
			}
			pkt = ep.Read()
		}
		flush()
	}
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
