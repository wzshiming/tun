package stack

import (
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// testLink returns a link whose queue takes 2 packets, and n packets for it, each of one byte, its number.
func testLink(ctx context.Context, n int) (linkEndpoint, stack.PacketBufferList) {
	link := linkEndpoint{channel.New(2, testMTU, ""), &linkRoom{ctx: ctx, size: 2}}
	var pkts stack.PacketBufferList
	for i := range n {
		pkts.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{byte(i)})}))
	}
	return link, pkts
}

func TestLinkQueueKeepsThePacketsThatFindItFull(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	link, pkts := testLink(ctx, 100)
	defer pkts.DecRef()
	wrote := make(chan struct{})
	defer func() { <-wrote }()
	go func() {
		defer close(wrote)
		if n, err := link.WritePackets(pkts); n != pkts.Len() || err != nil {
			t.Errorf("WritePackets = %d, %v, want %d, nil", n, err, pkts.Len())
		}
	}()
	for i := range pkts.Len() {
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			t.Fatalf("got %d packets, want %d", i, pkts.Len())
		}
		link.room.taken()
		if got := pkt.ToView().AsSlice()[0]; got != byte(i) {
			t.Fatalf("packet %d is number %d", i, got)
		}
		pkt.DecRef()
	}
}

func TestLinkQueueWaitEndsWithTheStack(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	link, pkts := testLink(ctx, 3)
	defer pkts.DecRef()
	time.AfterFunc(50*time.Millisecond, cancel)
	done := make(chan int, 1)
	go func() {
		n, _ := link.WritePackets(pkts)
		done <- n
	}()
	select {
	case n := <-done:
		if n != 2 {
			t.Errorf("WritePackets = %d, want 2", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("WritePackets still waits 10s after the stack ended")
	}
}
