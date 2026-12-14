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
// A write that fails loses its batch, which logf reports once for the failures in a row.
// With vnet, the file of dev when it carries virtio-net headers, it reads the packets whole instead, as readVnet does.
func readPackets(dev wgtun.Device, vnet *os.File, ep *channel.Endpoint, sys *systemTCP, write func([][]byte) error, logf func(format string, args ...any)) error {
	if vnet != nil {
		return readVnet(vnet, ep, sys, logf)
	}
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	sizes := make([]int, len(bufs))
	out := make([][]byte, 0, len(bufs))
	failing := false
	for {
		n, err := dev.Read(bufs, sizes, offset)
		out = out[:0]
		for i := range n {
			packet := bufs[i][offset : offset+sizes[i]]
			if sys != nil {
				switch sys.route(packet, false) {
				case toDevice:
					out = append(out, bufs[i][:offset+sizes[i]])
					continue
				case dropped:
					continue
				}
			}
			injectPacket(ep, packet)
		}
		if len(out) > 0 {
			werr := write(out)
			if werr != nil && !failing {
				logf("failed to write %d packets of the system's TCP to the device, which are lost: %v", len(out), werr)
			}
			failing = werr != nil
		}
		// ErrTooManySegments comes with the segments that fit; only the rest of the GSO packet is lost.
		if err != nil && !errors.Is(err, wgtun.ErrTooManySegments) {
			return err
		}
	}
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
