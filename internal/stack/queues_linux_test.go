package stack

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// testQueuePairs returns n pairs of connected packet sockets, which keep the bounds of each packet as the queues of a TUN do: ours, for the stack's end, and theirs, for the kernel's.
func testQueuePairs(t *testing.T, n int) (ours, theirs []*os.File) {
	t.Helper()
	for range n {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("socketpair: %v", err)
		}
		a, b := os.NewFile(uintptr(fds[0]), "ours"), os.NewFile(uintptr(fds[1]), "theirs")
		t.Cleanup(func() { a.Close(); b.Close() })
		ours, theirs = append(ours, a), append(theirs, b)
	}
	return ours, theirs
}

// queueWriters writes each flow's packets, with their header, to the queue it hashes to, in order.
func TestQueueWritersKeepEachFlowOnItsQueueInOrder(t *testing.T) {
	const queues, flows, each = 3, 8, 20
	ours, theirs := testQueuePairs(t, queues)
	qw := newQueueWriters(t.Context(), ours, t.Logf)
	h := vnetHdr{flags: vnetFlagNeedsCsum, hdrLen: 40, csumStart: 20, csumOffset: 16}
	target := netip.MustParseAddrPort("192.0.2.1:443")
	sent := map[int][]byte{}
	for i := range each {
		for f := range flows {
			packet := testTransport(header.TCPProtocolNumber, netip.AddrPortFrom(testClient4, uint16(4000+f)), target, []byte{byte(i)})
			sent[f] = packet
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
			qw.write(h, pkt)
			pkt.DecRef()
		}
	}
	qw.close()

	wantHdr := make([]byte, vnetHdrLen)
	h.encode(wantHdr)
	got := 0
	for q, f := range theirs {
		next := map[uint16]byte{}
		buf := make([]byte, 65535)
		rc, err := f.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		for {
			var n int
			// A read of the descriptor itself, not blocking, tells the queue drained by EAGAIN.
			rc.Control(func(fd uintptr) { n, err = unix.Read(int(fd), buf) })
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if err != nil {
				t.Fatalf("queue %d read: %v", q, err)
			}
			if !bytes.Equal(buf[:vnetHdrLen], wantHdr) {
				t.Fatalf("queue %d: header % x, want % x", q, buf[:vnetHdrLen], wantHdr)
			}
			packet := buf[vnetHdrLen:n]
			if want := flowHash(packet) % queues; want != uint32(q) {
				t.Errorf("a packet that hashes to queue %d went to %d", want, q)
			}
			tcp := testTCPOf(packet)
			port, seq := tcp.SourcePort(), tcp.Payload()[0]
			if seq != next[port] {
				t.Fatalf("queue %d: flow from port %d got packet %d, want %d", q, port, seq, next[port])
			}
			next[port]++
			got++
		}
	}
	if got != flows*each {
		t.Errorf("queues got %d packets, want %d", got, flows*each)
	}
}

// readQueues hands the stack the packets of every queue, and once one fails, closes them all and returns its error.
func TestReadQueuesReadsEveryQueueUntilOneFails(t *testing.T) {
	const queues, each = 3, 10
	ours, theirs := testQueuePairs(t, queues)
	var mu sync.Mutex
	var injected [][]byte
	inject := func(p []byte) {
		mu.Lock()
		injected = append(injected, bytes.Clone(p))
		mu.Unlock()
	}
	done := make(chan error, 1)
	go func() { done <- readQueues(ours, inject, nil, t.Logf) }()
	target := netip.MustParseAddrPort("192.0.2.1:443")
	for q, f := range theirs {
		for i := range each {
			packet := testTransport(header.UDPProtocolNumber, netip.AddrPortFrom(testClient4, uint16(4000+q)), target, []byte{byte(i)})
			if _, err := f.Write(append(make([]byte, vnetHdrLen), packet...)); err != nil {
				t.Fatalf("queue %d write: %v", q, err)
			}
		}
	}
	deadline := time.Now().Add(testWait)
	for {
		mu.Lock()
		n := len(injected)
		mu.Unlock()
		if n == queues*each {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stack got %d packets, want %d", n, queues*each)
		}
		time.Sleep(time.Millisecond)
	}
	// The kernel's end of one queue going away fails its read.
	theirs[1].Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("readQueues = nil, want the error of the failed read")
		}
	case <-time.After(testWait):
		t.Fatal("readQueues still reading after a queue failed")
	}
	for q, f := range ours {
		if _, err := f.Write([]byte{0}); !errors.Is(err, os.ErrClosed) {
			t.Errorf("queue %d write after readQueues = %v, want it closed", q, err)
		}
	}
}

// A packet of any number of parts goes out whole, in one write: the stack merges the small writes of a handler without copying them together.
func TestWritePartsTakesAnyNumberOfParts(t *testing.T) {
	ours, theirs := testQueuePairs(t, 1)
	for _, n := range []int{1, maxParts, maxParts + 1, 3 * maxParts} {
		var parts [][]byte
		for i := range n {
			parts = append(parts, []byte{byte(i), byte(i >> 8)})
		}
		if err := writeParts(ours[0], parts); err != nil {
			t.Fatalf("%d parts: %v", n, err)
		}
		buf := make([]byte, 65535)
		got, err := theirs[0].Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:got], bytes.Join(parts, nil)) {
			t.Errorf("%d parts came out as %d bytes, or not in order", n, got)
		}
	}
}
