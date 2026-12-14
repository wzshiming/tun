package stack

import (
	"bytes"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// testTransport returns a packet of transport, TCP or UDP, from src to dst with payload and a full checksum.
func testTransport(transport tcpip.TransportProtocolNumber, src, dst netip.AddrPort, payload []byte) []byte {
	thLen := header.UDPMinimumSize
	if transport == header.TCPProtocolNumber {
		thLen = header.TCPMinimumSize
	}
	ipLen := header.IPv6MinimumSize
	if src.Addr().Is4() {
		ipLen = header.IPv4MinimumSize
	}
	packet := make([]byte, ipLen+thLen+len(payload))
	if src.Addr().Is4() {
		ip := header.IPv4(packet)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(transport), SrcAddr: addrOf(src.Addr()), DstAddr: addrOf(dst.Addr())})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(packet).Encode(&header.IPv6Fields{PayloadLength: uint16(thLen + len(payload)), TransportProtocol: transport, HopLimit: 64, SrcAddr: addrOf(src.Addr()), DstAddr: addrOf(dst.Addr())})
	}
	seg := packet[ipLen:]
	if transport == header.TCPProtocolNumber {
		header.TCP(seg).Encode(&header.TCPFields{SrcPort: src.Port(), DstPort: dst.Port(), SeqNum: 1, AckNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagAck, WindowSize: 1024})
	} else {
		header.UDP(seg).Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(len(seg))})
	}
	copy(seg[thLen:], payload)
	testChecksum(packet, false)
	return packet
}

// testChecksum sets the transport checksum of packet, the full one, or the partial one of the pseudo-header alone, as the kernel leaves it for a NEEDS_CSUM packet.
func testChecksum(packet []byte, partial bool) {
	var transport tcpip.TransportProtocolNumber
	var seg []byte
	var src, dst tcpip.Address
	if header.IPVersion(packet) == header.IPv4Version {
		ip := header.IPv4(packet)
		transport, seg, src, dst = ip.TransportProtocol(), ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	} else {
		ip := header.IPv6(packet)
		transport, seg, src, dst = tcpip.TransportProtocolNumber(ip.NextHeader()), ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
	}
	at := 6
	if transport == header.TCPProtocolNumber {
		at = 16
	}
	seg[at], seg[at+1] = 0, 0
	xsum := header.PseudoHeaderChecksum(transport, src, dst, uint16(len(seg)))
	if !partial {
		xsum = ^checksum.Checksum(seg, xsum)
	}
	seg[at], seg[at+1] = byte(xsum>>8), byte(xsum)
}

func TestVnetHdrEncodesAndDecodes(t *testing.T) {
	h := vnetHdr{flags: vnetFlagNeedsCsum, gsoType: vnetGSOTCPv6, hdrLen: 60, gsoSize: 1440, csumStart: 40, csumOffset: 16}
	b := make([]byte, vnetHdrLen)
	h.encode(b)
	if want := []byte{1, 4, 60, 0, 0xa0, 0x05, 40, 0, 16, 0}; !bytes.Equal(b, want) {
		t.Fatalf("encode = %v, want %v", b, want)
	}
	got, err := decodeVnetHdr(b)
	if err != nil || got != h {
		t.Fatalf("decodeVnetHdr = %+v, %v, want %+v", got, err, h)
	}
	if _, err := decodeVnetHdr(b[:9]); err == nil {
		t.Error("decodeVnetHdr of 9 bytes succeeded")
	}
}

func TestVnetHdrOfAGSOPacket(t *testing.T) {
	newPkt := func(gso stack.GSO, payload int) *stack.PacketBuffer {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 60, Payload: buffer.MakeWithData(make([]byte, payload))})
		pkt.TransportHeader().Push(header.TCPMinimumSize)
		pkt.NetworkHeader().Push(header.IPv4MinimumSize)
		pkt.GSOOptions = gso
		return pkt
	}
	gso := stack.GSO{Type: stack.GSOTCPv4, NeedsCsum: true, CsumOffset: 16, MSS: 1460, L3HdrLen: 20}
	for _, tt := range []struct {
		name    string
		gso     stack.GSO
		payload int
		want    vnetHdr
		ok      bool
	}{
		{"segmented", gso, 4 * 1460, vnetHdr{flags: vnetFlagNeedsCsum, gsoType: vnetGSOTCPv4, hdrLen: 40, gsoSize: 1460, csumStart: 20, csumOffset: 16}, true},
		{"within the MSS", gso, 100, vnetHdr{flags: vnetFlagNeedsCsum, hdrLen: 40, csumStart: 20, csumOffset: 16}, true},
		{"no GSO", stack.GSO{}, 100, vnetHdr{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pkt := newPkt(tt.gso, tt.payload)
			defer pkt.DecRef()
			if got, ok := vnetHdrOf(pkt); got != tt.want || ok != tt.ok {
				t.Errorf("vnetHdrOf = %+v, %v, want %+v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestSplitUDPCutsTheDatagramsAtTheGSOSize(t *testing.T) {
	for _, tt := range []struct{ src, dst string }{
		{"10.0.0.2:4000", "192.0.2.1:443"},
		{"[fd00::2]:4000", "[2001:db8::1]:443"},
	} {
		t.Run(tt.src, func(t *testing.T) {
			payload := make([]byte, 2500)
			for i := range payload {
				payload[i] = byte(i)
			}
			src, dst := netip.MustParseAddrPort(tt.src), netip.MustParseAddrPort(tt.dst)
			packet := testTransport(header.UDPProtocolNumber, src, dst, payload)
			testChecksum(packet, true)
			var got [][]byte
			if err := splitUDP(packet, 1000, func(seg []byte) { got = append(got, bytes.Clone(seg)) }); err != nil {
				t.Fatalf("splitUDP: %v", err)
			}
			if len(got) != 3 {
				t.Fatalf("splitUDP delivered %d datagrams, want 3", len(got))
			}
			for i, seg := range got {
				want := payload[i*1000 : min(len(payload), (i+1)*1000)]
				var udp header.UDP
				if src.Addr().Is4() {
					ip := header.IPv4(seg)
					if !ip.IsValid(len(seg)) || !ip.IsChecksumValid() || int(ip.TotalLength()) != len(seg) {
						t.Fatalf("datagram %d has a bad IPv4 header", i)
					}
					udp = ip.Payload()
				} else {
					ip := header.IPv6(seg)
					if !ip.IsValid(len(seg)) || int(ip.PayloadLength()) != len(seg)-header.IPv6MinimumSize {
						t.Fatalf("datagram %d has a bad IPv6 header", i)
					}
					udp = ip.Payload()
				}
				if int(udp.Length()) != len(udp) || !bytes.Equal(udp.Payload(), want) || udp.SourcePort() != src.Port() || udp.DestinationPort() != dst.Port() {
					t.Errorf("datagram %d: length %d of %d, ports %d->%d, payload equal %v", i, udp.Length(), len(udp), udp.SourcePort(), udp.DestinationPort(), bytes.Equal(udp.Payload(), want))
				}
			}
		})
	}
	if err := splitUDP([]byte{0x45}, 1000, func([]byte) {}); err == nil {
		t.Error("splitUDP of a truncated packet succeeded")
	}
}

func TestTransportChecksumValid(t *testing.T) {
	src, dst := netip.MustParseAddrPort("10.0.0.2:4000"), netip.MustParseAddrPort("192.0.2.1:443")
	src6, dst6 := netip.MustParseAddrPort("[fd00::2]:4000"), netip.MustParseAddrPort("[2001:db8::1]:443")
	for _, transport := range []tcpip.TransportProtocolNumber{header.TCPProtocolNumber, header.UDPProtocolNumber} {
		for _, ends := range [][2]netip.AddrPort{{src, dst}, {src6, dst6}} {
			packet := testTransport(transport, ends[0], ends[1], []byte("payload"))
			if !transportChecksumValid(packet) {
				t.Errorf("protocol %d from %v: a full checksum is invalid", transport, ends[0])
			}
			packet[len(packet)-1] ^= 1
			if transportChecksumValid(packet) {
				t.Errorf("protocol %d from %v: a corrupted payload is valid", transport, ends[0])
			}
		}
	}
	noSum := testTransport(header.UDPProtocolNumber, src, dst, []byte("payload"))
	header.UDP(header.IPv4(noSum).Payload()).SetChecksum(0)
	if !transportChecksumValid(noSum) {
		t.Error("an IPv4 datagram without a checksum is invalid")
	}
}

// TestSystemRouteRewritesAPartialChecksum checks that route rewrites a segment whose checksum the kernel left partial into the one it rewrites from a full checksum, once the kernel completes it.
func TestSystemRouteRewritesAPartialChecksum(t *testing.T) {
	for _, tt := range []struct{ self, peer, client, target string }{
		{"198.18.0.1", "198.18.0.2", "198.18.0.1:40000", "192.0.2.1:443"},
		{"fd00::1", "fd00::2", "[fd00::1]:40000", "[2001:db8::1]:443"},
	} {
		t.Run(tt.self, func(t *testing.T) {
			self, peerIP := netip.MustParseAddr(tt.self), netip.MustParseAddr(tt.peer)
			client, target := netip.MustParseAddrPort(tt.client), netip.MustParseAddrPort(tt.target)
			fam := &systemFamily{self: addrOf(self), peer: addrOf(peerIP), selfIP: self, peerIP: peerIP, port: 5000, byPort: map[uint16]*systemFlow{}}
			m := &systemTCP{flows: map[systemKey]*systemFlow{}}
			if self.Is4() {
				fam.netProto, m.fams[0] = header.IPv4ProtocolNumber, fam
			} else {
				fam.netProto, m.fams[1] = header.IPv6ProtocolNumber, fam
			}
			f := &systemFlow{key: systemKey{client: client, target: target}, fam: fam, port: 1024, forward: true}
			m.flows[f.key], fam.byPort[f.port] = f, f
			payload := bytes.Repeat([]byte("0123456789"), 300)
			for _, dir := range []struct {
				name     string
				src, dst netip.AddrPort
				wantSrc  netip.AddrPort
				wantDst  netip.AddrPort
			}{
				{"to the system", client, target, netip.AddrPortFrom(peerIP, 1024), netip.AddrPortFrom(self, 5000)},
				{"to the client", netip.AddrPortFrom(self, 5000), netip.AddrPortFrom(peerIP, 1024), target, client},
			} {
				full := testTransport(header.TCPProtocolNumber, dir.src, dir.dst, payload)
				partial := bytes.Clone(full)
				testChecksum(partial, true)
				if v := m.route(full, false); v != toDevice {
					t.Fatalf("%s: route of a full checksum = %v, want toDevice", dir.name, v)
				}
				if v := m.route(partial, true); v != toDevice {
					t.Fatalf("%s: route of a partial checksum = %v, want toDevice", dir.name, v)
				}
				if !transportChecksumValid(full) {
					t.Errorf("%s: the rewritten full checksum is invalid", dir.name)
				}
				// The kernel completes the partial checksum it is handed, which is then the full one.
				testChecksum(partial, false)
				if !bytes.Equal(partial, full) {
					t.Errorf("%s: the rewritten partial segment, completed, differs from the rewritten full one", dir.name)
				}
				want := testTransport(header.TCPProtocolNumber, dir.wantSrc, dir.wantDst, payload)
				if !bytes.Equal(full, want) {
					t.Errorf("%s: rewritten segment differs from one from %v to %v", dir.name, dir.wantSrc, dir.wantDst)
				}
			}
		})
	}
}
