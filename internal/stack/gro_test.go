package stack

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"

	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// testGROSegment returns a TCP segment from src to dst carrying payload at seq, with flags, in a buffer with room to grow to 65535 bytes.
func testGROSegment(src, dst netip.AddrPort, seq uint32, flags header.TCPFlags, payload []byte) []byte {
	packet := testTransport(header.TCPProtocolNumber, src, dst, payload)
	tcp := testTCPOf(packet)
	tcp.SetSequenceNumber(seq)
	tcp.SetFlags(uint8(flags))
	testChecksum(packet, false)
	return append(make([]byte, 0, 65535), packet...)
}

func testTCPOf(packet []byte) header.TCP {
	if header.IPVersion(packet) == header.IPv4Version {
		return header.TCP(header.IPv4(packet).Payload())
	}
	return header.TCP(header.IPv6(packet).Payload())
}

func testPayload(n int, seed byte) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = seed + byte(i)
	}
	return p
}

func TestCoalesceTCPMergesTheSegmentsOfAFlow(t *testing.T) {
	for _, tt := range []struct{ client, target string }{
		{"10.0.0.2:4000", "192.0.2.1:443"},
		{"[fd00::2]:4000", "[2001:db8::1]:443"},
	} {
		t.Run(tt.client, func(t *testing.T) {
			client, target := netip.MustParseAddrPort(tt.client), netip.MustParseAddrPort(tt.target)
			// Odd lengths put the data of the second and third at odd offsets.
			p1, p2, p3 := testPayload(1001, 1), testPayload(1001, 2), testPayload(500, 3)
			packets := [][]byte{
				testGROSegment(client, target, 100, header.TCPFlagAck, p1),
				testGROSegment(client, target, 1101, header.TCPFlagAck, p2),
				testGROSegment(client, target, 2102, header.TCPFlagAck|header.TCPFlagPsh, p3),
			}
			got := coalesceTCP(packets)
			if len(got) != 1 {
				t.Fatalf("coalesceTCP left %d packets, want 1", len(got))
			}
			packet := got[0]
			want := testGROSegment(client, target, 100, header.TCPFlagAck|header.TCPFlagPsh, slices.Concat(p1, p2, p3))
			if !bytes.Equal(packet, want) {
				t.Errorf("merged segment differs from the one segment of their data")
			}
			if !transportChecksumValid(packet) {
				t.Errorf("merged segment's checksum is invalid")
			}
			if header.IPVersion(packet) == header.IPv4Version && !header.IPv4(packet).IsChecksumValid() {
				t.Errorf("merged packet's IPv4 header checksum is invalid")
			}
		})
	}
}

func TestCoalesceTCPCarriesABadChecksumOver(t *testing.T) {
	client, target := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("192.0.2.1:443")
	first := testGROSegment(client, target, 100, header.TCPFlagAck, testPayload(1000, 1))
	second := testGROSegment(client, target, 1100, header.TCPFlagAck, testPayload(1000, 2))
	second[len(second)-1] ^= 0x40
	got := coalesceTCP([][]byte{first, second})
	if len(got) != 1 {
		t.Fatalf("coalesceTCP left %d packets, want 1", len(got))
	}
	if transportChecksumValid(got[0]) {
		t.Error("a segment merged with a corrupted one has a valid checksum")
	}
}

func TestCoalesceTCPKeepsEachFlowInOrder(t *testing.T) {
	a, b := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("10.0.0.2:4001")
	target := netip.MustParseAddrPort("192.0.2.1:443")
	a1 := testGROSegment(a, target, 100, header.TCPFlagAck, testPayload(100, 1))
	b1 := testGROSegment(b, target, 500, header.TCPFlagAck, testPayload(100, 2))
	a2 := testGROSegment(a, target, 200, header.TCPFlagAck, testPayload(100, 3))
	b2 := testGROSegment(b, target, 600, header.TCPFlagAck, testPayload(100, 4))
	got := coalesceTCP([][]byte{a1, b1, a2, b2})
	if len(got) != 2 {
		t.Fatalf("interleaved flows: coalesceTCP left %d packets, want 2", len(got))
	}
	for i, seq := range []uint32{100, 500} {
		if tcp := testTCPOf(got[i]); tcp.SequenceNumber() != seq || len(tcp.Payload()) != 200 {
			t.Errorf("packet %d: seq %d with %d bytes, want seq %d with 200", i, tcp.SequenceNumber(), len(tcp.Payload()), seq)
		}
	}

	// The third segment arriving before the second must not have the second merged after it.
	s1 := testGROSegment(a, target, 100, header.TCPFlagAck, testPayload(100, 1))
	s3 := testGROSegment(a, target, 300, header.TCPFlagAck, testPayload(100, 3))
	s2 := testGROSegment(a, target, 200, header.TCPFlagAck, testPayload(100, 2))
	got = coalesceTCP([][]byte{s1, s3, s2})
	var seqs []uint32
	for _, p := range got {
		seqs = append(seqs, testTCPOf(p).SequenceNumber())
	}
	if !slices.Equal(seqs, []uint32{100, 300, 200}) {
		t.Errorf("out of order: sequence numbers %v, want [100 300 200]", seqs)
	}
}

func TestCoalesceTCPLeavesSegmentsThatEndARun(t *testing.T) {
	client, target := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("192.0.2.1:443")
	data := testPayload(100, 1)
	for _, tt := range []struct {
		name  string
		first []byte
		next  []byte
	}{
		{"after a PSH", testGROSegment(client, target, 100, header.TCPFlagAck|header.TCPFlagPsh, data), testGROSegment(client, target, 200, header.TCPFlagAck, data)},
		{"a FIN", testGROSegment(client, target, 100, header.TCPFlagAck, data), testGROSegment(client, target, 200, header.TCPFlagAck|header.TCPFlagFin, data)},
		{"a pure ACK", testGROSegment(client, target, 100, header.TCPFlagAck, data), testGROSegment(client, target, 200, header.TCPFlagAck, nil)},
		{"after a pure ACK", testGROSegment(client, target, 100, header.TCPFlagAck, nil), testGROSegment(client, target, 100, header.TCPFlagAck, data)},
		{"a gap", testGROSegment(client, target, 100, header.TCPFlagAck, data), testGROSegment(client, target, 201, header.TCPFlagAck, data)},
		{"another flow", testGROSegment(client, target, 100, header.TCPFlagAck, data), testGROSegment(netip.MustParseAddrPort("10.0.0.3:4000"), target, 200, header.TCPFlagAck, data)},
		{"over 64 KiB", testGROSegment(client, target, 100, header.TCPFlagAck, testPayload(40000, 1)), testGROSegment(client, target, 40100, header.TCPFlagAck, testPayload(30000, 1))},
		{"UDP", testTransport(header.UDPProtocolNumber, client, target, data), testTransport(header.UDPProtocolNumber, client, target, data)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first, next := bytes.Clone(tt.first), bytes.Clone(tt.next)
			got := coalesceTCP([][]byte{tt.first, tt.next})
			if len(got) != 2 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], next) {
				t.Errorf("coalesceTCP changed the packets, left %d", len(got))
			}
		})
	}
}

// oneAtATimeDevice reads one packet of packets at a time, all but the first once busy is closed, and once they are all read, blocks until released, then fails with errRead.
type oneAtATimeDevice struct {
	writeFailDevice
	packets  [][]byte
	reads    int
	busy     chan struct{}
	drained  chan struct{}
	released chan struct{}
	once     sync.Once
}

var errRead = errors.New("read failed")

func (d *oneAtATimeDevice) BatchSize() int { return 1 }

func (d *oneAtATimeDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if d.reads++; d.reads > 1 {
		<-d.busy
	}
	if len(d.packets) == 0 {
		d.once.Do(func() { close(d.drained) })
		<-d.released
		return 0, errRead
	}
	sizes[0] = copy(bufs[0][offset:], d.packets[0])
	d.packets = d.packets[1:]
	return 1, nil
}

// readAhead reads a device on while the stack takes a packet, and hands the stack the segments read meanwhile merged.
func TestReadAheadMergesTheSegmentsReadWhileTheStackWorks(t *testing.T) {
	client, target := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("192.0.2.1:443")
	p1, p2, p3 := testPayload(100, 1), testPayload(100, 2), testPayload(100, 3)
	dev := &oneAtATimeDevice{
		packets: [][]byte{
			testGROSegment(client, target, 100, header.TCPFlagAck, p1),
			testGROSegment(client, target, 200, header.TCPFlagAck, p2),
			testGROSegment(client, target, 300, header.TCPFlagAck, p3),
		},
		busy:     make(chan struct{}),
		drained:  make(chan struct{}),
		released: make(chan struct{}),
	}
	var injected [][]byte
	h := &packetHandler{
		inject: func(packet []byte) {
			if len(injected) == 0 {
				// The stack is busy with the first packet until the device has read the others.
				close(dev.busy)
				<-dev.drained
			} else {
				close(dev.released)
			}
			injected = append(injected, bytes.Clone(packet))
		},
		logf: func(string, ...any) {},
	}
	err := readAhead(dev, 4, h)
	if !errors.Is(err, errRead) {
		t.Errorf("readAhead = %v, want %v", err, errRead)
	}
	if len(injected) != 2 {
		t.Fatalf("readAhead injected %d packets, want the first and the other two merged", len(injected))
	}
	if got := testTCPOf(injected[1]).Payload(); !bytes.Equal(got, slices.Concat(p2, p3)) {
		t.Errorf("second packet carries %d bytes, want the 200 of the second and third", len(got))
	}
}

// readAhead stops at the device's error, the packets read before it injected, and leaves no reader behind.
func TestReadAheadReturnsTheErrorOfTheDevice(t *testing.T) {
	dev := &oneAtATimeDevice{busy: make(chan struct{}), drained: make(chan struct{}), released: make(chan struct{})}
	close(dev.busy)
	close(dev.released)
	h := &packetHandler{inject: func([]byte) {}, logf: func(string, ...any) {}}
	if err := readAhead(dev, 2, h); !errors.Is(err, errRead) {
		t.Errorf("readAhead = %v, want %v", err, errRead)
	}
	closed := &closedDevice{}
	if err := readAhead(closed, 2, h); !errors.Is(err, os.ErrClosed) {
		t.Errorf("readAhead of a closed device = %v, want %v", err, os.ErrClosed)
	}
}

// closedDevice reads a packet that fits, with tun.ErrTooManySegments, then fails as a closed device does.
type closedDevice struct {
	writeFailDevice
	reads int
}

func (d *closedDevice) BatchSize() int { return 1 }

func (d *closedDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	d.reads++
	if d.reads == 1 {
		sizes[0] = copy(bufs[0][offset:], []byte{0x45})
		return 1, wgtun.ErrTooManySegments
	}
	return 0, os.ErrClosed
}
