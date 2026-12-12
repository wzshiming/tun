package stack

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/capture"
)

// FuzzInjectPacket hands the stack arbitrary packets, as anything on the machine may write any to the TUN:
// the stack and the UDP and ICMP handlers, which parse each on the packet goroutine, must not panic.
// The flows they start are accepted and echo what they read once.
func FuzzInjectPacket(f *testing.F) {
	src4, dst4 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("203.0.113.1")
	src6, dst6 := netip.MustParseAddr("fd00::2"), netip.MustParseAddr("2001:db8::1")
	f.Add(fuzzIPv4(src4, dst4, header.UDPProtocolNumber, fuzzUDP(src4, dst4, 5000, 53, []byte("query"))))
	f.Add(fuzzIPv4(src4, dst4, header.ICMPv4ProtocolNumber, fuzzICMPv4Echo(7, 1, []byte("ping"))))
	f.Add(fuzzIPv4(src4, dst4, header.TCPProtocolNumber, fuzzTCPSyn(src4, dst4, 40000, 443)))
	f.Add(fuzzIPv6(src6, dst6, header.UDPProtocolNumber, fuzzUDP(src6, dst6, 5000, 53, []byte("query"))))
	f.Add(fuzzIPv6(src6, dst6, header.ICMPv6ProtocolNumber, fuzzICMPv6Echo(src6, dst6, 7, 1, []byte("ping"))))
	f.Add(fuzzIPv6(src6, dst6, header.TCPProtocolNumber, fuzzTCPSyn(src6, dst6, 40000, 443)))
	f.Add([]byte{0x45, 0, 0, 20})
	f.Add([]byte{0x60})

	ctx, cancel := context.WithCancel(context.Background())
	handler := netflow.HandlerFunc(func(ctx context.Context, fl netflow.Flow) {
		conn, err := fl.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(100 * time.Millisecond))
		b := make([]byte, 65535)
		if n, err := conn.Read(b); err == nil {
			conn.Write(b[:n])
		}
	})
	g := &gateway{
		ctx:               ctx,
		handler:           handler,
		logf:              func(string, ...any) {},
		answerTimeout:     time.Second,
		keepAliveIdle:     time.Minute,
		keepAliveInterval: time.Second,
		udp:               capture.Sessions[netip.AddrPort, struct{}]{Max: 64, QueueLen: 4},
		icmp:              capture.Sessions[icmpKey, struct{}]{Max: 64, QueueLen: 4},
	}
	s, ep, err := g.newStack(nil, Options{MTU: testMTU, MaxTCPHandshakes: 64, LinkQueueLen: 64})
	if err != nil {
		f.Fatal(err)
	}
	// What the stack sends goes nowhere.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for pkt := ep.ReadContext(ctx); pkt != nil; pkt = ep.ReadContext(ctx) {
			pkt.DecRef()
		}
	}()
	f.Cleanup(func() {
		cancel()
		g.stop()
		s.RemoveNIC(nicID)
		s.Close()
		g.abortUntilDrained(s)
		s.Wait()
		<-drained
	})

	f.Fuzz(func(t *testing.T, packet []byte) {
		injectPacket(ep, packet)
	})
}

func fuzzIPv4(src, dst netip.Addr, proto tcpip.TransportProtocolNumber, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(proto),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(b[header.IPv4MinimumSize:], payload)
	return b
}

func fuzzIPv6(src, dst netip.Addr, proto tcpip.TransportProtocolNumber, payload []byte) []byte {
	b := make([]byte, header.IPv6MinimumSize+len(payload))
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(payload)),
		TransportProtocol: proto,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16(src.As16()),
		DstAddr:           tcpip.AddrFrom16(dst.As16()),
	})
	copy(b[header.IPv6MinimumSize:], payload)
	return b
}

func fuzzPseudo(src, dst netip.Addr, proto tcpip.TransportProtocolNumber, length int) uint16 {
	return header.PseudoHeaderChecksum(proto, tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice()), uint16(length))
}

func fuzzUDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, header.UDPMinimumSize+len(payload))
	u := header.UDP(b)
	u.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(b))})
	copy(b[header.UDPMinimumSize:], payload)
	u.SetChecksum(^u.CalculateChecksum(checksum.Checksum(payload, fuzzPseudo(src, dst, header.UDPProtocolNumber, len(b)))))
	return b
}

func fuzzTCPSyn(src, dst netip.Addr, sport, dport uint16) []byte {
	b := make([]byte, header.TCPMinimumSize)
	h := header.TCP(b)
	h.Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: 1, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlagSyn, WindowSize: 65535})
	h.SetChecksum(^h.CalculateChecksum(fuzzPseudo(src, dst, header.TCPProtocolNumber, len(b))))
	return b
}

func fuzzICMPv4Echo(ident, seq uint16, payload []byte) []byte {
	b := make([]byte, header.ICMPv4MinimumSize+len(payload))
	b[0] = byte(header.ICMPv4Echo)
	binary.BigEndian.PutUint16(b[4:], ident)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[header.ICMPv4MinimumSize:], payload)
	binary.BigEndian.PutUint16(b[2:], ^checksum.Checksum(b, 0))
	return b
}

func fuzzICMPv6Echo(src, dst netip.Addr, ident, seq uint16, payload []byte) []byte {
	b := make([]byte, header.ICMPv6MinimumSize+4+len(payload))
	b[0] = byte(header.ICMPv6EchoRequest)
	binary.BigEndian.PutUint16(b[4:], ident)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], payload)
	binary.BigEndian.PutUint16(b[2:], ^checksum.Checksum(b, fuzzPseudo(src, dst, header.ICMPv6ProtocolNumber, len(b))))
	return b
}
