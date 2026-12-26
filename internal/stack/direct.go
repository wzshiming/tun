package stack

import (
	"context"
	"os"
	"sync"
	"sync/atomic"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// packetWriter is a device whose packets are written from any goroutine at the cost of a copy, as a Wintun ring takes them.
// WritePacket writes the packet that parts make up, in their order.
type packetWriter interface {
	WritePacket(parts [][]byte) error
}

// deviceAs returns the device dev is or wraps, as Unwrap returns it, that is a T.
func deviceAs[T any](dev wgtun.Device) (t T, ok bool) {
	for d := dev; d != nil; {
		if t, ok = d.(T); ok {
			return t, true
		}
		u, wraps := d.(interface{ Unwrap() wgtun.Device })
		if !wraps {
			break
		}
		d = u.Unwrap()
	}
	return t, false
}

// directEndpoint is a channel endpoint that writes each packet to dev as the stack sends it, instead of queueing it for writePackets:
// waking another goroutine for a burst takes longer than copying it to the ring.
type directEndpoint struct {
	*channel.Endpoint
	ctx  context.Context
	dev  packetWriter
	logf func(format string, args ...any)
	// failing is set while the writes fail, for logf to report the failures in a row once.
	failing *atomic.Bool
}

// WritePackets writes pkts to the device, but for one over the MTU, which would not fit. One whose write fails is lost, as writePackets has it.
func (e directEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, pkt := range pkts.AsSlice() {
		if pkt.Size() > int(e.MTU()) {
			continue
		}
		err := e.dev.WritePacket(pkt.AsSlices())
		logWriteFailure(e.ctx, e.failing, e.logf, err)
	}
	return pkts.Len(), nil
}

// datagramWriter writes the packets of any other protocol than TCP to a device as the stack sends them, from the goroutine that has it send them, instead of queueing them for writePackets:
// a datagram takes less to write than to wake another goroutine for, and none follows it to share the write.
type datagramWriter struct {
	ctx context.Context
	// queues are those of a device that carries virtio-net headers, and write writes to any other device.
	queues []*os.File
	write  func([][]byte) error
	logf   func(format string, args ...any)
	// failing is set while the writes fail, for logf to report the failures in a row once.
	failing atomic.Bool
	bufs    sync.Pool // of *[]byte, with offset bytes in front of the packet
}

// send writes pkt, whose write failing loses it, as writePackets has it. With queues it goes to the one the flow of its answer hashes to, so that the packets of a flow stay in order.
func (w *datagramWriter) send(pkt *stack.PacketBuffer) {
	size := offset + pkt.Size()
	views, skip := pkt.AsViewList()
	pooled, _ := w.bufs.Get().(*[]byte)
	if pooled == nil {
		pooled = new([]byte)
	}
	defer w.bufs.Put(pooled)
	if cap(*pooled) < size {
		*pooled = make([]byte, size)
	}
	buf := (*pooled)[:size]
	n := offset
	for v := views.Front(); v != nil; v = v.Next() {
		part := v.AsSlice()
		// The headroom left in front of the headers is no part of the packet.
		skipped := min(skip, len(part))
		skip -= skipped
		n += copy(buf[n:], part[skipped:])
	}
	var err error
	if len(w.queues) > 0 {
		vnetHdr{}.encode(buf[offset-vnetHdrLen:])
		_, err = w.queues[answerHash(buf[offset:])%uint32(len(w.queues))].Write(buf[offset-vnetHdrLen:])
	} else {
		err = w.write([][]byte{buf})
	}
	logWriteFailure(w.ctx, &w.failing, w.logf, err)
}

// logWriteFailure has logf report err, unless nil, of the write of a packet to the device, once for the failures in a row, which failing tells, and not once ctx ended, as the device is closed under the write then.
func logWriteFailure(ctx context.Context, failing *atomic.Bool, logf func(format string, args ...any), err error) {
	if failed := err != nil; failing.Load() != failed && failing.Swap(failed) != failed && failed && ctx.Err() == nil {
		logf("failed to write a packet to the device, which is lost: %v", err)
	}
}
