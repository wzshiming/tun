package stack

import (
	"net/netip"
	"sync"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestFlowHashKeepsAFlowOnOneShard(t *testing.T) {
	client, client2 := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("10.0.0.2:4001")
	target, target2 := netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.2:53")
	hash := func(transport tcpip.TransportProtocolNumber, src, dst netip.AddrPort, payload string) uint32 {
		return flowHash(testTransport(transport, src, dst, []byte(payload)))
	}
	if hash(header.TCPProtocolNumber, client, target, "a") != hash(header.TCPProtocolNumber, client, target, "bb") {
		t.Error("two segments of a TCP flow hash apart")
	}
	if hash(header.UDPProtocolNumber, client, target, "a") != hash(header.UDPProtocolNumber, client, target2, "bb") {
		t.Error("two datagrams of a UDP session to different targets hash apart")
	}
	c6, t6 := netip.MustParseAddrPort("[fd00::2]:4000"), netip.MustParseAddrPort("[2001:db8::1]:53")
	if hash(header.UDPProtocolNumber, c6, t6, "a") != hash(header.UDPProtocolNumber, c6, netip.AddrPortFrom(t6.Addr(), 54), "b") {
		t.Error("two IPv6 datagrams of a UDP session hash apart")
	}
	// Different flows spread, which a few of them, hashed alike, would make unlikely.
	seen := map[uint32]bool{}
	for port := range uint16(16) {
		seen[hash(header.TCPProtocolNumber, netip.AddrPortFrom(client.Addr(), 4000+port), target, "a")%4] = true
	}
	if len(seen) < 3 {
		t.Errorf("16 TCP flows of one client hash to %d of 4 shards", len(seen))
	}
	if hash(header.TCPProtocolNumber, client2, target, "a") == hash(header.TCPProtocolNumber, client, target, "a") {
		t.Error("two TCP flows of one client hash alike")
	}
	for _, packet := range [][]byte{nil, {0x45, 0}, {0x60}, {0x00, 1, 2}} {
		flowHash(packet) // must not panic
	}
}

// orderDispatcher records the order in which each flow's packets, numbered by their first payload byte, reach the stack.
type orderDispatcher struct {
	mu    sync.Mutex
	flows map[uint32][]byte
	n     int
}

func (d *orderDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	b := pkt.ToView().AsSlice()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.flows[flowHash(b)] = append(d.flows[flowHash(b)], b[len(b)-1])
	d.n++
}

func (d *orderDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// The injector hands each flow's packets to the stack in the order it got them, and close returns once all have reached it.
func TestInjectorKeepsEachFlowInOrder(t *testing.T) {
	for _, shards := range []int{1, 4} {
		ep := channel.New(1, testMTU, "")
		d := &orderDispatcher{flows: map[uint32][]byte{}}
		ep.Attach(d)
		in := newInjector(nil, ep, shards, false)
		target := netip.MustParseAddrPort("192.0.2.1:443")
		const flows, each = 16, 200
		for i := range each {
			for f := range flows {
				client := netip.AddrPortFrom(testClient4, uint16(4000+f))
				proto := header.TCPProtocolNumber
				if f%2 == 1 {
					proto = header.UDPProtocolNumber
				}
				in.inject(testTransport(proto, client, target, []byte{byte(i)}))
			}
		}
		in.close()
		if d.n != flows*each {
			t.Fatalf("%d shards: %d packets reached the stack by close, want %d", shards, d.n, flows*each)
		}
		for hash, got := range d.flows {
			for i, b := range got {
				if b != byte(i) {
					t.Fatalf("%d shards: flow %x got packet %d at %d", shards, hash, b, i)
				}
			}
		}
		ep.Close()
	}
}

func TestNewStackGrowsTheTCPReceiveBufferPastGVisorsMaximum(t *testing.T) {
	g := &gateway{}
	s, _, err := g.newStack(nil, nil, nil, Options{MTU: testMTU})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	var rcv tcpip.TCPReceiveBufferSizeRangeOption
	if e := s.TransportProtocolOption(tcp.ProtocolNumber, &rcv); e != nil {
		t.Fatal(e)
	}
	if rcv.Max != maxReceiveBuffer || rcv.Default != tcp.DefaultReceiveBufferSize {
		t.Errorf("receive buffer sizes = %+v, want the default %d growing to %d", rcv, tcp.DefaultReceiveBufferSize, maxReceiveBuffer)
	}
	var moderate tcpip.TCPModerateReceiveBufferOption
	if e := s.TransportProtocolOption(tcp.ProtocolNumber, &moderate); e != nil || !moderate {
		t.Errorf("receive buffer moderation = %v, %v, want on", moderate, e)
	}
}

// A packet of any other protocol than TCP is through the stack once inject returns, whatever the shards.
func TestInjectorHandsTheStackDatagramsAtOnce(t *testing.T) {
	ep := channel.New(1, testMTU, "")
	defer ep.Close()
	d := &orderDispatcher{flows: map[uint32][]byte{}}
	ep.Attach(d)
	in := newInjector(nil, ep, 4, true)
	defer in.close()
	for i, target := range []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")} {
		in.inject(testTransport(header.UDPProtocolNumber, netip.AddrPortFrom(testClient4, 4000), target, []byte{byte(i)}))
		if d.n != i+1 {
			t.Fatalf("%d datagrams reached the stack, want %d", d.n, i+1)
		}
	}
}

// The answer to a packet hashes to the queue of the packet itself.
func TestAnswerHashIsTheFlowHashOfWhatItAnswers(t *testing.T) {
	for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
		for _, ends := range [][2]string{{"10.0.0.2:4444", "192.0.2.1:53"}, {"[fd00::2]:4444", "[2001:db8::1]:53"}} {
			client, target := netip.MustParseAddrPort(ends[0]), netip.MustParseAddrPort(ends[1])
			if got, want := answerHash(testTransport(proto, target, client, nil)), flowHash(testTransport(proto, client, target, nil)); got != want {
				t.Errorf("answer from %v to %v hashes to %x, want %x", target, client, got, want)
			}
		}
	}
	if got := answerHash([]byte{0}); got != 0 {
		t.Errorf("what is no IP packet hashes to %x, want 0", got)
	}
}

func TestHeadersLenEndsAtTheData(t *testing.T) {
	c4, t4 := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("192.0.2.1:443")
	c6, t6 := netip.MustParseAddrPort("[fd00::2]:4000"), netip.MustParseAddrPort("[2001:db8::1]:443")
	const data = "data"
	for _, proto := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
		for _, packet := range [][]byte{testTransport(proto, c4, t4, []byte(data)), testTransport(proto, c6, t6, []byte(data))} {
			if got, want := headersLen(packet), len(packet)-len(data); got != want {
				t.Errorf("protocol %d: the headers of %x take %d bytes, want %d", proto, packet, got, want)
			}
			// One cut short, or whose lengths go past its end, is all headers at most.
			for n := range packet {
				if got := headersLen(packet[:n]); got > n {
					t.Errorf("protocol %d: the headers of %d bytes take %d", proto, n, got)
				}
			}
		}
	}
}
