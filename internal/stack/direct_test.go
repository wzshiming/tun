package stack

import (
	"errors"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// partsWriter is a packetWriter that keeps the packets written to it, or fails with err.
type partsWriter struct {
	packets []string
	err     error
}

func (w *partsWriter) WritePacket(parts [][]byte) error {
	if w.err != nil {
		return w.err
	}
	var packet []byte
	for _, part := range parts {
		packet = append(packet, part...)
	}
	w.packets = append(w.packets, string(packet))
	return nil
}

func testPackets(payloads ...string) stack.PacketBufferList {
	var pkts stack.PacketBufferList
	for _, p := range payloads {
		pkts.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte(p))}))
	}
	return pkts
}

func TestDirectEndpointWritesEachPacketWithinTheMTU(t *testing.T) {
	w := &partsWriter{}
	link := directEndpoint{channel.New(1, 8, ""), t.Context(), w, t.Logf, new(atomic.Bool)}
	pkts := testPackets("one", "longer than the MTU", "two")
	defer pkts.DecRef()
	if n, err := link.WritePackets(pkts); n != 3 || err != nil {
		t.Errorf("WritePackets = %d, %v, want 3, nil", n, err)
	}
	if len(w.packets) != 2 || w.packets[0] != "one" || w.packets[1] != "two" {
		t.Errorf("wrote %q, want [one two]", w.packets)
	}
	if n := link.NumQueued(); n != 0 {
		t.Errorf("%d packets queued, want none", n)
	}
}

func TestDirectEndpointReportsFailuresInARowOnce(t *testing.T) {
	w, reports := &partsWriter{}, 0
	link := directEndpoint{channel.New(1, 1500, ""), t.Context(), w, func(string, ...any) { reports++ }, new(atomic.Bool)}
	pkts := testPackets("one", "two")
	defer pkts.DecRef()
	for i, err := range []error{errors.New("no"), errors.New("no"), nil, errors.New("no")} {
		w.err = err
		link.WritePackets(pkts)
		if want := []int{1, 1, 1, 2}[i]; reports != want {
			t.Errorf("%d reports after write %d, want %d", reports, i, want)
		}
	}
}
