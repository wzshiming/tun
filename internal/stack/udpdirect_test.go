package stack

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
)

// testReseal gives an IPv4 packet the right header checksum again.
func testReseal(packet []byte) []byte {
	ip := header.IPv4(packet)
	ip.SetChecksum(0)
	ip.SetChecksum(^ip.CalculateChecksum())
	return packet
}

func TestParseUDPTakesWholeUnicastDatagrams(t *testing.T) {
	client4, target4 := netip.MustParseAddrPort("10.0.0.2:4444"), netip.MustParseAddrPort("192.0.2.1:53")
	client6, target6 := netip.MustParseAddrPort("[fd00::2]:4444"), netip.MustParseAddrPort("[2001:db8::1]:53")
	// make4 and make6 return a datagram as change leaves it.
	make4 := func(change func(ip header.IPv4)) []byte {
		p := testUDPPacket(client4, target4, "payload", false)
		change(header.IPv4(p))
		return testReseal(p)
	}
	make6 := func(change func(ip header.IPv6)) []byte {
		p := testUDPPacket(client6, target6, "payload", false)
		change(header.IPv6(p))
		return p
	}
	to := func(client, target string) []byte {
		return testUDPPacket(netip.MustParseAddrPort(client), netip.MustParseAddrPort(target), "payload", false)
	}
	badHeader := testUDPPacket(client4, target4, "payload", false)
	badHeader[8]--
	options := make4(func(header.IPv4) {})
	options = append(append(bytes.Clone(options[:20]), 1, 1, 1, 0), options[20:]...)
	options[0]++
	header.IPv4(options).SetTotalLength(uint16(len(options)))
	testReseal(options)

	for _, tc := range []struct {
		name    string
		packet  []byte
		checked bool
		want    bool
	}{
		{"IPv4", make4(func(header.IPv4) {}), false, true},
		{"IPv6", make6(func(header.IPv6) {}), false, true},
		{"IPv4 with bytes past its end", append(make4(func(header.IPv4) {}), 1, 2, 3), false, true},
		{"IPv6 with bytes past its end", append(make6(func(header.IPv6) {}), 1, 2, 3), false, true},
		{"IPv4 without a payload", testUDPPacket(client4, target4, "", false), false, true},
		{"IPv4 without a UDP checksum", make4(func(ip header.IPv4) { header.UDP(ip[20:]).SetChecksum(0) }), false, true},
		{"IPv6 without a UDP checksum", make6(func(ip header.IPv6) { header.UDP(ip[40:]).SetChecksum(0) }), false, false},
		{"IPv4 with a bad UDP checksum", testUDPPacket(client4, target4, "payload", true), false, false},
		{"IPv6 with a bad UDP checksum", testUDPPacket(client6, target6, "payload", true), false, false},
		{"IPv4 with a partial UDP checksum", testUDPPacket(client4, target4, "payload", true), true, true},
		{"IPv6 with a partial UDP checksum", testUDPPacket(client6, target6, "payload", true), true, true},
		{"IPv4 with a bad header checksum", badHeader, true, false},
		{"IPv4 options", options, false, false},
		{"IPv4 first fragment", make4(func(ip header.IPv4) { ip.SetFlagsFragmentOffset(header.IPv4FlagMoreFragments, 0) }), false, false},
		{"IPv4 last fragment", make4(func(ip header.IPv4) { ip.SetFlagsFragmentOffset(0, 8) }), false, false},
		{"IPv4 not to be fragmented", make4(func(ip header.IPv4) { ip.SetFlagsFragmentOffset(header.IPv4FlagDontFragment, 0) }), false, true},
		{"IPv4 cut short", make4(func(header.IPv4) {})[:30], true, false},
		{"IPv6 cut short", make6(func(header.IPv6) {})[:50], true, false},
		{"IPv4 header alone", make4(func(header.IPv4) {})[:20], true, false},
		{"IPv6 header alone", make6(func(header.IPv6) {})[:40], true, false},
		{"IPv4 total length below the headers", make4(func(ip header.IPv4) { ip.SetTotalLength(27) }), true, false},
		{"IPv6 payload length below the header", make6(func(ip header.IPv6) { ip.SetPayloadLength(7) }), true, false},
		{"IPv4 UDP length short of the packet", make4(func(ip header.IPv4) { header.UDP(ip[20:]).SetLength(9) }), true, false},
		{"IPv4 UDP length past the packet", make4(func(ip header.IPv4) { header.UDP(ip[20:]).SetLength(900) }), true, false},
		{"IPv4 TCP", make4(func(ip header.IPv4) { ip[9] = uint8(header.TCPProtocolNumber) }), true, false},
		{"IPv6 behind an extension header", make6(func(ip header.IPv6) { ip.SetNextHeader(uint8(header.IPv6HopByHopOptionsExtHdrIdentifier)) }), true, false},
		{"to IPv4 broadcast", to("10.0.0.2:68", "255.255.255.255:67"), false, true},
		{"from IPv4 broadcast", to("255.255.255.255:1", "192.0.2.1:2"), false, false},
		{"to IPv4 multicast", to("10.0.0.2:5353", "224.0.0.251:5353"), false, false},
		{"to IPv4 loopback", to("10.0.0.2:1", "127.0.0.1:2"), false, false},
		{"from IPv4 unspecified", to("0.0.0.0:1", "192.0.2.1:2"), false, false},
		{"to IPv6 multicast", to("[fd00::2]:5353", "[ff02::fb]:5353"), false, false},
		{"to IPv6 loopback", to("[fd00::2]:1", "[::1]:2"), false, false},
		{"to IPv4-mapped", to("[fd00::2]:1", "[::ffff:192.0.2.1]:2"), false, false},
		{"from IPv6 link-local", to("[fe80::2]:1", "[2001:db8::1]:2"), false, true},
		{"nothing", nil, true, false},
		{"neither IPv4 nor IPv6", []byte{0x55}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, client, target, datagram, ok := parseUDP(tc.packet, tc.checked)
			if ok != tc.want {
				t.Fatalf("taken = %v, want %v", ok, tc.want)
			}
			if !ok {
				return
			}
			if want := map[bool]string{true: "payload"}[len(tc.packet) > 28]; string(datagram.Payload()) != want {
				t.Errorf("payload = %q, want %q", datagram.Payload(), want)
			}
			wantClient, wantTarget := client4, target4
			if tc.packet[0]>>4 == 6 {
				wantClient, wantTarget = client6, target6
			}
			if tc.name != "from IPv6 link-local" && tc.name != "to IPv4 broadcast" && (client != wantClient || target != wantTarget) {
				t.Errorf("from %v to %v, want from %v to %v", client, target, wantClient, wantTarget)
			}
		})
	}
}

// testStackReply returns the packet the stack makes of payload sent from src by reply.
func testStackReply(t *testing.T, read func() *stack.PacketBuffer, reply udpReply, payload []byte, src netip.AddrPort) []byte {
	t.Helper()
	if err := reply.writeThroughStack(payload, src); err != nil {
		t.Fatal(err)
	}
	pkt := read()
	if pkt == nil {
		t.Fatal("the stack sent nothing")
	}
	defer pkt.DecRef()
	return bytes.Join(pkt.AsSlices(), nil)
}

// TestUDPWriterSendsWhatTheStackWould compares the packets of a udpWriter to those the stack makes of the same datagrams, by each way a device takes them.
func TestUDPWriterSendsWhatTheStackWould(t *testing.T) {
	g := &gateway{ctx: t.Context()}
	var stacked []byte
	s, ep, err := g.newStack(nil, nil, func(bufs [][]byte) error { stacked = bytes.Clone(bufs[0][offset:]); return nil }, Options{MTU: testMTU})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	parts := &partsWriter{}
	var written []byte
	writers := []struct {
		name string
		w    *udpWriter
		take func() []byte
	}{
		{"write", &udpWriter{write: func(bufs [][]byte) error { written = bytes.Clone(bufs[0][offset:]); return nil }}, func() []byte { return written }},
		{"packetWriter", &udpWriter{dev: parts}, func() []byte { return []byte(parts.packets[len(parts.packets)-1]) }},
		{"queue", &udpWriter{queues: []*os.File{w}}, func() []byte {
			b := make([]byte, 65535)
			n, err := r.Read(b)
			if err != nil {
				t.Fatal(err)
			}
			h, err := decodeVnetHdr(b[:n])
			if err != nil {
				t.Fatal(err)
			}
			packet := b[vnetHdrLen:n]
			if h.gsoType != vnetGSONone || !h.needsCsum() || int(h.hdrLen) != int(h.csumStart)+header.UDPMinimumSize {
				t.Errorf("header %+v, want one that leaves the checksum alone to the kernel", h)
			}
			// As the kernel completes it.
			sum := packet[h.csumStart+h.csumOffset:]
			x := ^checksum.Checksum(packet[h.csumStart:], 0)
			if x == 0 {
				x = 0xffff
			}
			sum[0], sum[1] = byte(x>>8), byte(x)
			return packet
		}},
	}
	for _, w := range writers {
		w.w.ctx, w.w.ep, w.w.logf = t.Context(), ep, t.Logf
	}
	large := bytes.Repeat([]byte{0xa5, 1, 2}, testMTU)
	for _, fam := range []struct {
		name        string
		src, client netip.AddrPort
		ipLen       int
	}{
		{"IPv4", netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("10.0.0.2:4444"), header.IPv4MinimumSize},
		{"IPv6", netip.MustParseAddrPort("[2001:db8::1]:53"), netip.MustParseAddrPort("[fd00::2]:4444"), header.IPv6MinimumSize},
	} {
		most := testMTU - fam.ipLen - header.UDPMinimumSize
		// The payload whose two bytes make the checksum compute to zero, which is sent as all ones.
		sealed := header.UDP(testUDPPacket(fam.src, fam.client, "\x00\x00", false)[fam.ipLen:]).Checksum()
		zero := []byte{byte(sealed >> 8), byte(sealed)}
		for _, payload := range [][]byte{large[:most], nil, {1}, zero, large[:1001]} {
			reply := udpReply{session: nil, routes: &routeCache{s: s}, netProto: netProtoOf(fam.client.Addr()), client: fam.client}
			want := testStackReply(t, func() *stack.PacketBuffer {
				return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(stacked)})
			}, reply, payload, fam.src)
			if bytes.Equal(payload, zero) {
				if got := header.UDP(want[fam.ipLen:]).Checksum(); got != 0xffff {
					t.Fatalf("%s: the checksum of the zero payload is %#x, want all ones", fam.name, got)
				}
			}
			for _, w := range writers {
				if !w.w.send(fam.src, fam.client, 7, payload) {
					t.Fatalf("%s %s: a datagram of %d bytes left to the stack", fam.name, w.name, len(payload))
				}
				got := bytes.Clone(w.take())
				if fam.ipLen == header.IPv4MinimumSize {
					if !header.IPv4(got).IsChecksumValid() {
						t.Errorf("%s %s: bad IPv4 header checksum", fam.name, w.name)
					}
					header.IPv4(got).SetID(header.IPv4(want).ID())
					testReseal(got)
				}
				if !bytes.Equal(got, want) {
					t.Errorf("%s %s: sent %x, want %x", fam.name, w.name, got, want)
				}
			}
		}
		for _, w := range writers {
			if w.w.send(fam.src, fam.client, 0, large[:most+1]) {
				t.Errorf("%s %s: sent a datagram over the MTU, want it left to the stack", fam.name, w.name)
			}
		}
	}
}

func TestUDPWriterReportsFailuresInARowOnce(t *testing.T) {
	g := &gateway{ctx: t.Context()}
	s, ep, err := g.newStack(nil, nil, nil, Options{MTU: testMTU})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	var fail error
	reports := 0
	w := &udpWriter{ctx: t.Context(), ep: ep, write: func([][]byte) error { return fail }, logf: func(string, ...any) { reports++ }}
	for i, err := range []error{errors.New("no"), errors.New("no"), nil, errors.New("no")} {
		fail = err
		if !w.send(netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("10.0.0.2:4444"), 0, []byte("x")) {
			t.Fatal("left to the stack")
		}
		if want := []int{1, 1, 1, 2}[i]; reports != want {
			t.Errorf("%d reports after write %d, want %d", reports, i, want)
		}
	}
}

func TestDirectUDPTakesDatagramsOnlyWithAHandlerAndStackSystem(t *testing.T) {
	packet := testUDPPacket(netip.MustParseAddrPort("10.0.0.2:1"), netip.MustParseAddrPort("192.0.2.1:2"), "x", false)
	if (&gateway{udpWriter: &udpWriter{}}).directUDP(packet, false) {
		t.Error("took a datagram without a handler for it")
	}
	if (&gateway{handler: testSink}).directUDP(packet, false) {
		t.Error("took a datagram without a udpWriter, which only StackSystem has")
	}
	g := &gateway{ctx: t.Context(), handler: testSink, udpWriter: &udpWriter{}}
	if !g.directUDP(packet, false) {
		t.Error("left a datagram to the stack with a handler and a udpWriter")
	}
	g.stop()
	g.flows.Wait()
}

// TestOnlyStackSystemCarriesUDPPastTheStack tells the packets of a udpWriter, whose identifications count up from 1, from those of the stack, whose are random.
func TestOnlyStackSystemCarriesUDPPastTheStack(t *testing.T) {
	for _, tt := range []struct {
		stack  Stack
		direct bool
	}{
		{StackGVisor, false},
		{StackMixed, false},
		{StackSystem, true},
	} {
		t.Run(string(tt.stack), func(t *testing.T) {
			env := testServeWith(t, Options{Stack: tt.stack}, testEcho)
			conn := env.dialUDP(t, "192.0.2.1:53")
			defer conn.Close()
			direct := true
			var ids []uint32
			for i := range uint32(3) {
				testDeliver(t, conn, conn, "x")
				id := env.dev.lastUDPID.Load()
				ids = append(ids, id)
				direct = direct && id == i+1
			}
			if direct != tt.direct {
				t.Errorf("the replies have the identifications %d, want those of a udpWriter: %v", ids, tt.direct)
			}
		})
	}
}

// TestUDPRepliesKeepTheirOrderAcrossTheMTU has a handler send datagrams over and under the MTU in turn, which take different ways to the device.
func TestUDPRepliesKeepTheirOrderAcrossTheMTU(t *testing.T) {
	const replies = 100
	env := testServeWith(t, Options{Stack: StackSystem}, netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		conn.Read(make([]byte, 1))
		for i := range replies {
			b := make([]byte, []int{100, 2 * testMTU}[i%2])
			b[0] = byte(i)
			conn.Write(b)
		}
	}))
	conn := env.dialUDP(t, "192.0.2.1:53")
	defer conn.Close()
	testSend(t, conn, "x")
	b := make([]byte, 3*testMTU)
	for i := range replies {
		if _, err := conn.Read(b); err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
		if int(b[0]) != i {
			t.Fatalf("got reply %d, want %d", b[0], i)
		}
	}
}
