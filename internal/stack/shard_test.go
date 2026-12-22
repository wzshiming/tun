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
		in := newInjector(nil, ep, shards)
		target := netip.MustParseAddrPort("192.0.2.1:443")
		const flows, each = 16, 200
		for i := range each {
			for f := range flows {
				client := netip.AddrPortFrom(testClient4, uint16(4000+f))
				in.inject(testTransport(header.TCPProtocolNumber, client, target, []byte{byte(i)}))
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
	s, _, err := g.newStack(nil, false, Options{MTU: testMTU})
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
