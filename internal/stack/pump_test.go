package stack

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Serve writes a packet of at most the link MTU, so a packet that fills the MTU, and the fragments of one that exceeds it, must come through whole.
func TestServeWritesPacketsUpToTheMTUAndFragmentsLargerOnes(t *testing.T) {
	env := testServe(t, Options{})
	for _, tc := range []struct {
		name    string
		target  string
		payload int
	}{
		{"IPv4 below the MTU", "203.0.113.1:7", testMTU - 28 - 1},
		{"IPv4 filling the MTU", "203.0.113.1:7", testMTU - 28},
		{"IPv4 fragmented", "203.0.113.1:7", 4000},
		{"IPv6 filling the MTU", "[2001:db8::1]:7", testMTU - 48},
		{"IPv6 fragmented", "[2001:db8::1]:7", 4000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := env.dialUDP(t, tc.target)
			defer conn.Close()
			want := make([]byte, tc.payload)
			rand.Read(want)
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("client write of %d bytes: %v", len(want), err)
			}
			got := make([]byte, 65535)
			conn.SetReadDeadline(time.Now().Add(testWait))
			n, err := conn.Read(got)
			if err != nil {
				t.Fatalf("client read of the %d-byte echo: %v%s", len(want), err, env.returned())
			}
			if !bytes.Equal(got[:n], want) {
				t.Errorf("echo = %d bytes, want the %d sent%s", n, len(want), env.returned())
			}
		})
	}
}

// capDevice records the room past offset of the buffers it is written.
type capDevice struct {
	writeFailDevice
	batch int
	room  chan int
}

func (d *capDevice) BatchSize() int { return d.batch }

func (d *capDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		d.room <- cap(b) - offset
	}
	return len(bufs), nil
}

// A Linux TUN with offloads coalesces a flow's segments into the first one's buffer, within its capacity, so a batching device gets room for 65535 bytes; so does one that takes a packet at a time, whose MTU may grow.
func TestWritePacketsLeavesABatchingDeviceRoomToCoalesce(t *testing.T) {
	for _, tc := range []struct{ batch, room int }{{1, 65535}, {testBatch, 65535}} {
		dev := &capDevice{batch: tc.batch, room: make(chan int, 1)}
		ep := channel.New(16, testMTU, "")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			writePackets(ctx, dev, nil, ep, func() {}, testWrite(dev), func(string, ...any) {})
		}()
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{0x45, 0, 0, 20})})
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		ep.WritePackets(pkts)
		pkt.DecRef()
		if got := testReceive(t, dev.room, "the device write of a queued packet"); got != tc.room {
			t.Errorf("BatchSize %d: buffer room past offset = %d, want %d", tc.batch, got, tc.room)
		}
		cancel()
		<-done
		ep.Close()
	}
}

// sizeDevice records the size of each packet it is written.
type sizeDevice struct {
	writeFailDevice
	sizes chan int
}

func (d *sizeDevice) BatchSize() int { return 1 }

func (d *sizeDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		d.sizes <- len(b) - offset
	}
	return len(bufs), nil
}

// A packet over the MTU of the link when it was made goes out once the MTU grows past it.
func TestWritePacketsFollowsTheMTUOfTheLink(t *testing.T) {
	dev := &sizeDevice{sizes: make(chan int, 1)}
	ep := channel.New(16, 1280, "")
	defer ep.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		writePackets(ctx, dev, nil, ep, func() {}, testWrite(dev), func(string, ...any) {})
	}()
	defer func() {
		cancel()
		<-done
	}()
	write := func(n int) {
		p := make([]byte, n)
		p[0] = 0x45
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		ep.WritePackets(pkts)
		pkt.DecRef()
	}
	write(2000) // over the MTU: dropped
	write(100)
	if got := testReceive(t, dev.sizes, "the packet within the MTU"); got != 100 {
		t.Fatalf("device got a packet of %d bytes, want the 100-byte one alone", got)
	}
	ep.SetMTU(9000)
	write(2000)
	if got := testReceive(t, dev.sizes, "the packet within the grown MTU"); got != 2000 {
		t.Errorf("device got a packet of %d bytes, want 2000", got)
	}
}

func TestDrainEventsFollowsEachMTUUpdate(t *testing.T) {
	events := make(chan tun.Event, 3)
	events <- tun.EventUp
	events <- tun.EventMTUUpdate
	events <- tun.EventMTUUpdate
	close(events)
	updates := 0
	drainEvents(events, nil, func() { updates++ })
	if updates != 2 {
		t.Errorf("mtuUpdate called %d times, want 2", updates)
	}
}

func TestPacketHandlerWritesSelfAddressedPacketsBack(t *testing.T) {
	v4 := func(src, dst string) []byte {
		p := make([]byte, 40)
		p[0] = 0x45
		p[9] = 6
		copy(p[12:16], netip.MustParseAddr(src).AsSlice())
		copy(p[16:20], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	v6 := func(src, dst string) []byte {
		p := make([]byte, 60)
		p[0] = 0x60
		p[6] = 6
		copy(p[8:24], netip.MustParseAddr(src).AsSlice())
		copy(p[24:40], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	for _, tc := range []struct {
		name   string
		packet []byte
		back   bool
	}{
		{"v4 to itself", v4("198.18.0.1", "198.18.0.1"), true},
		{"v4 out", v4("198.18.0.1", "1.1.1.1"), false},
		{"v6 to itself", v6("fd00:6a77:7761::1", "fd00:6a77:7761::1"), true},
		{"v6 out", v6("fd00:6a77:7761::1", "2606:4700:4700::1111"), false},
		{"short", []byte{0x45, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var written [][]byte
			var injected int
			h := &packetHandler{
				inject: func([]byte) { injected++ },
				write:  func(bufs [][]byte) error { written = append(written, bufs...); return nil },
				logf:   t.Logf,
			}
			buf := make([]byte, offset+65535)
			copy(buf[offset:], tc.packet)
			h.add(buf, len(tc.packet))
			h.flush()
			if tc.back {
				if len(written) != 1 || injected != 0 || string(written[0][offset:]) != string(tc.packet) {
					t.Fatalf("wrote %d, injected %d; want the packet written back unchanged and nothing injected", len(written), injected)
				}
			} else if len(written) != 0 || injected != 1 {
				t.Fatalf("wrote %d, injected %d; want the packet injected", len(written), injected)
			}
		})
	}
}

func TestFillTransportChecksumOfASelfAddressedIPv6Segment(t *testing.T) {
	addr := tcpip.AddrFrom16Slice(netip.MustParseAddr("fd00:6a77:7761::1").AsSlice())
	packet := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize+5)
	header.IPv6(packet).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(header.TCPMinimumSize + 5),
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           addr,
		DstAddr:           addr,
	})
	tcp := header.TCP(packet[header.IPv6MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: 49332, DstPort: 443, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
	copy(tcp[header.TCPMinimumSize:], "hello")

	var written [][]byte
	h := &packetHandler{
		inject: func([]byte) { t.Fatal("a self-addressed packet went to the stack") },
		write:  func(bufs [][]byte) error { written = append(written, bufs...); return nil },
		logf:   t.Logf,
	}
	buf := make([]byte, offset+65535)
	copy(buf[offset:], packet)
	h.add(buf, len(packet))
	h.flush()
	if len(written) != 1 {
		t.Fatalf("wrote %d packets, want 1", len(written))
	}
	out := header.TCP(written[0][offset+header.IPv6MinimumSize:])
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, addr, addr, uint16(len(out)))
	if out.Checksum() == 0 || checksum.Checksum(out, xsum) != 0xffff {
		t.Fatalf("checksum %#04x of the segment written back does not check", out.Checksum())
	}
}

func TestPacketHandlerWritesBackWhatGoesToTheDevicesAddresses(t *testing.T) {
	own := netip.MustParseAddr("198.18.0.1")
	for _, tc := range []struct {
		name     string
		src, dst string
		back     bool
	}{
		{"answer of a transparent proxy", "1.1.1.1", "198.18.0.1", true},
		{"to itself", "198.18.0.1", "198.18.0.1", true},
		{"out", "198.18.0.1", "1.1.1.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := make([]byte, 40)
			packet[0] = 0x45
			copy(packet[12:16], netip.MustParseAddr(tc.src).AsSlice())
			copy(packet[16:20], netip.MustParseAddr(tc.dst).AsSlice())
			var written, injected int
			h := &packetHandler{
				inject: func([]byte) { injected++ },
				local:  func(a netip.Addr) bool { return a == own },
				write:  func(bufs [][]byte) error { written += len(bufs); return nil },
				logf:   t.Logf,
			}
			buf := make([]byte, offset+65535)
			copy(buf[offset:], packet)
			h.add(buf, len(packet))
			h.flush()
			if want := map[bool][2]int{true: {1, 0}, false: {0, 1}}[tc.back]; [2]int{written, injected} != want {
				t.Fatalf("wrote %d, injected %d; want %v", written, injected, want)
			}
		})
	}
}
