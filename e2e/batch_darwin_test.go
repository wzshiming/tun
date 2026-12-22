package e2e

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/tun/internal/privileged"
)

// TestE2ERootBatch sends packets into a TUN nobody reads yet, and has one read return several of them, and the reads all: the kernel queues them, rather than one at a time.
func TestE2ERootBatch(t *testing.T) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dev := ttOpen(t, ctx, ttConfig(nil))
	conn, err := net.Dial("udp4", ttUDPEchoTarget.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := []byte("a packet of TestE2ERootBatch")
	const packets = 32
	for range packets {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	time.AfterFunc(10*time.Second, func() { dev.Close() })
	const offset = 16
	bufs, sizes := make([][]byte, dev.BatchSize()), make([]int, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+65535)
	}
	got, most := 0, 0
	for got < packets {
		n, err := dev.Read(bufs, sizes, offset)
		if err != nil {
			t.Fatalf("read after %d of %d packets: %v", got, packets, err)
		}
		most = max(most, n)
		for i := range n {
			// The system sends packets of its own into a new interface.
			if bytes.HasSuffix(bufs[i][offset:offset+sizes[i]], payload) {
				got++
			}
		}
	}
	if most < 2 {
		t.Errorf("each read returned one of the %d packets queued, want several at once", packets)
	}
	t.Logf("a read returned up to %d packets", most)
}
