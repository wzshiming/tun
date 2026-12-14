package stack

import (
	"context"
	"errors"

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
func readPackets(dev wgtun.Device, ep *channel.Endpoint, sys *systemTCP, write func([][]byte) error, logf func(format string, args ...any)) error {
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
				switch sys.route(packet) {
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
func writePackets(ctx context.Context, dev wgtun.Device, ep *channel.Endpoint, write func([][]byte) error, logf func(format string, args ...any)) {
	bufs := make([][]byte, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	batch := make([][]byte, 0, len(bufs))
	failing := false
	for pkt := ep.ReadContext(ctx); pkt != nil; pkt = ep.ReadContext(ctx) {
		batch = batch[:0]
		for pkt != nil {
			// A packet over the MTU would be cut short, so it is dropped instead.
			if buf := bufs[len(batch)]; pkt.Size() <= int(ep.MTU()) {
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
		if len(batch) > 0 {
			err := write(batch)
			if err != nil && !failing && ctx.Err() == nil {
				logf("failed to write %d packets to the device, which are lost: %v", len(batch), err)
			}
			failing = err != nil
		}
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
