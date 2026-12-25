package stack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/wzshiming/netflow"

	"github.com/wzshiming/tun/internal/peer"
)

func TestSystemFamilyAllocTakesTheNextFreePortAndFailsWhenAllAreTaken(t *testing.T) {
	fam := &systemFamily{byPort: map[uint16]*systemFlow{}}
	fam.byPort[systemPortFirst+1] = &systemFlow{}
	for _, want := range []uint16{systemPortFirst, systemPortFirst + 2} {
		port, ok := fam.alloc()
		if !ok || port != want {
			t.Fatalf("alloc = %d, %v, want %d, true", port, ok, want)
		}
		fam.byPort[port] = &systemFlow{}
	}
	for len(fam.byPort) < systemPortCount {
		port, ok := fam.alloc()
		if !ok {
			t.Fatalf("alloc failed with %d of %d ports taken", len(fam.byPort), systemPortCount)
		}
		if port < systemPortFirst {
			t.Fatalf("alloc = %d, below %d", port, systemPortFirst)
		}
		fam.byPort[port] = &systemFlow{}
	}
	if port, ok := fam.alloc(); ok {
		t.Fatalf("alloc = %d with every port taken, want it to fail", port)
	}
}

// testSegment returns a TCP segment from src to dst with flags, its sequence and acknowledgment numbers and payload.
func testSegment(src, dst netip.AddrPort, flags header.TCPFlags, seq, ack uint32, payload string) []byte {
	tcp := make([]byte, header.TCPMinimumSize+len(payload))
	header.TCP(tcp).Encode(&header.TCPFields{SrcPort: src.Port(), DstPort: dst.Port(), SeqNum: seq, AckNum: ack, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 1024})
	copy(tcp[header.TCPMinimumSize:], payload)
	netProto := header.IPv4ProtocolNumber
	if src.Addr().Is6() {
		netProto = header.IPv6ProtocolNumber
	}
	packet := quote(netProto, header.TCPProtocolNumber, src.Addr(), dst.Addr(), tcp)
	return packet
}

func TestTCPResetAnswersTheSegment(t *testing.T) {
	client, target := netip.MustParseAddrPort("10.0.0.2:40000"), netip.MustParseAddrPort("192.0.2.1:80")
	client6, target6 := netip.MustParseAddrPort("[fd00::2]:40000"), netip.MustParseAddrPort("[2001:db8::1]:80")
	for _, tt := range []struct {
		name           string
		client, target netip.AddrPort
		flags          header.TCPFlags
		seq, ack       uint32
		payload        string
		wantFlags      header.TCPFlags
		wantSeq        uint32
		wantAck        uint32
	}{
		{"syn", client, target, header.TCPFlagSyn, 100, 0, "", header.TCPFlagRst | header.TCPFlagAck, 0, 101},
		{"syn6", client6, target6, header.TCPFlagSyn, 100, 0, "", header.TCPFlagRst | header.TCPFlagAck, 0, 101},
		{"fin with data", client, target, header.TCPFlagFin, 100, 0, "abc", header.TCPFlagRst | header.TCPFlagAck, 0, 104},
		{"ack", client, target, header.TCPFlagAck | header.TCPFlagPsh, 100, 7000, "abc", header.TCPFlagRst, 7000, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rst := tcpReset(testSegment(tt.client, tt.target, tt.flags, tt.seq, tt.ack, tt.payload))
			if rst == nil {
				t.Fatal("tcpReset = nil")
			}
			rst = rst[offset:]
			var segment header.TCP
			var src, dst tcpip.Address
			if tt.client.Addr().Is4() {
				ip := header.IPv4(rst)
				if !ip.IsValid(len(rst)) || !ip.IsChecksumValid() {
					t.Fatalf("RST has an invalid IPv4 header: %x", rst)
				}
				segment, src, dst = ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
			} else {
				ip := header.IPv6(rst)
				if !ip.IsValid(len(rst)) {
					t.Fatalf("RST has an invalid IPv6 header: %x", rst)
				}
				segment, src, dst = ip.Payload(), ip.SourceAddress(), ip.DestinationAddress()
			}
			if src != addrOf(tt.target.Addr()) || dst != addrOf(tt.client.Addr()) {
				t.Errorf("RST from %v to %v, want from %v to %v", src, dst, tt.target.Addr(), tt.client.Addr())
			}
			if !segment.IsChecksumValid(src, dst, 0, 0) {
				t.Error("RST has an invalid TCP checksum")
			}
			if segment.SourcePort() != tt.target.Port() || segment.DestinationPort() != tt.client.Port() {
				t.Errorf("RST from port %d to %d, want from %d to %d", segment.SourcePort(), segment.DestinationPort(), tt.target.Port(), tt.client.Port())
			}
			if segment.Flags() != tt.wantFlags || segment.SequenceNumber() != tt.wantSeq || segment.AckNumber() != tt.wantAck {
				t.Errorf("RST flags %v seq %d ack %d, want flags %v seq %d ack %d", segment.Flags(), segment.SequenceNumber(), segment.AckNumber(), tt.wantFlags, tt.wantSeq, tt.wantAck)
			}
		})
	}
	if rst := tcpReset(testSegment(client, target, header.TCPFlagRst, 1, 0, "")); rst != nil {
		t.Errorf("tcpReset of a RST = %x, want nil", rst)
	}
}

func TestServeRefusesAnUnknownStack(t *testing.T) {
	dev := &fakeDevice{closed: make(chan struct{}), events: make(chan tun.Event)}
	err := Serve(context.Background(), dev, testEcho, Options{Stack: "kernel"})
	if err == nil || !strings.Contains(err.Error(), `unknown stack "kernel"`) {
		t.Fatalf("Serve = %v, want it to refuse the unknown stack", err)
	}
	if !dev.closedByServe() {
		t.Error("Serve did not close the device")
	}
}

// testSystemStacks runs test with each stack that hands TCP to the system.
func testSystemStacks(t *testing.T, test func(t *testing.T, st Stack)) {
	for _, st := range []Stack{StackMixed, StackSystem} {
		t.Run(string(st), func(t *testing.T) { test(t, st) })
	}
}

// testSystemConns serves st with addresses, the device's, and a handler that accepts each flow, echoes it and reports its conn.
func testSystemConns(t *testing.T, st Stack, addresses []netip.Prefix) (*testEnv, <-chan net.Conn) {
	t.Helper()
	conns := make(chan net.Conn, 4)
	env := testServeWith(t, Options{Stack: st, Addresses: addresses}, netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		if conn, err := netflow.Accept(f); err == nil {
			conns <- conn
			buf := make([]byte, 1024)
			for {
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				conn.Write(buf[:n])
			}
		}
	}))
	return env, conns
}

func TestSystemTCPServesWithTheSystemsConn(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		for _, target := range []string{"192.0.2.1:80", "[2001:db8::1]:443"} {
			t.Run(target, func(t *testing.T) {
				env, conns := testSystemConns(t, st, nil)
				client := env.dialTCP(t, target)
				defer client.Close()
				testDeliver(t, client, client, "through the system")
				var conn net.Conn
				select {
				case conn = <-conns:
				case <-time.After(testWait):
					t.Fatal("no conn reached the handler")
				}
				sc, ok := conn.(*systemConn)
				if !ok {
					t.Fatalf("handler's conn is %T, want the system's", conn)
				}
				if got := sc.LocalAddr().String(); got != target {
					t.Errorf("conn LocalAddr = %s, want the target %s", got, target)
				}
				if got, want := sc.RemoteAddr().String(), client.LocalAddr().String(); got != want {
					t.Errorf("conn RemoteAddr = %s, want the client %s", got, want)
				}
				// The system's own conn is from the peer of the device's address.
				from, _ := netip.ParseAddrPort(sc.Conn.RemoteAddr().String())
				want := peer.Of(testAddresses[0])
				if netip.MustParseAddrPort(target).Addr().Is6() {
					want = peer.Of(testAddresses[1])
				}
				if from.Addr() != want {
					t.Errorf("system's conn is from %v, want the peer %v", from, want)
				}
			})
		}
	})
}

func TestSystemTCPLeavesAFamilyWithoutAPeerToGVisor(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		env, conns := testSystemConns(t, st, []netip.Prefix{netip.PrefixFrom(testClient4, 32), netip.PrefixFrom(testClient6, 64)})
		for _, tt := range []struct {
			target string
			system bool
		}{
			{"192.0.2.1:80", false},
			{"[2001:db8::1]:443", true},
		} {
			client := env.dialTCP(t, tt.target)
			testDeliver(t, client, client, "hello")
			select {
			case conn := <-conns:
				if _, ok := conn.(*systemConn); ok != tt.system {
					t.Errorf("handler's conn of %s is %T, want the system's: %v", tt.target, conn, tt.system)
				}
			case <-time.After(testWait):
				t.Fatalf("no conn of %s reached the handler", tt.target)
			}
			client.Close()
		}
	})
}

func TestSystemTCPNeedsAnAddressWithAPeer(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		for _, addresses := range [][]netip.Prefix{nil, {netip.PrefixFrom(testClient4, 32), netip.PrefixFrom(testClient6, 128)}} {
			dev := &fakeDevice{closed: make(chan struct{}), events: make(chan tun.Event)}
			err := Serve(context.Background(), dev, testEcho, Options{Stack: st, Addresses: addresses})
			if err == nil || !strings.Contains(err.Error(), "needs an address whose subnet holds another address") {
				t.Errorf("Serve with addresses %v = %v, want it to fail for want of a peer", addresses, err)
			}
			if !dev.closedByServe() {
				t.Errorf("Serve with addresses %v did not close the device", addresses)
			}
		}
	})
}

func TestSystemTCPLeavesAFamilyItCannotListenOnToGVisor(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		// As on a host without IPv6: the system's TCP cannot listen on the IPv6 address, so gVisor serves IPv6 TCP and the system IPv4 TCP.
		prevTestListen := testSystemListen
		t.Cleanup(func() { testSystemListen = prevTestListen })
		testSystemListen = func(client *netstack.Net) func(netip.AddrPort) (net.Listener, error) {
			listen := prevTestListen(client)
			return func(addr netip.AddrPort) (net.Listener, error) {
				if addr.Addr().Is6() {
					return nil, errors.New("address family not supported by protocol")
				}
				return listen(addr)
			}
		}
		env, conns := testSystemConns(t, st, testAddresses)
		for _, tt := range []struct {
			target string
			system bool
		}{
			{"192.0.2.1:80", true},
			{"[2001:db8::1]:443", false},
		} {
			client := env.dialTCP(t, tt.target)
			testDeliver(t, client, client, "hello")
			select {
			case conn := <-conns:
				if _, ok := conn.(*systemConn); ok != tt.system {
					t.Errorf("handler's conn of %s is %T, want the system's: %v", tt.target, conn, tt.system)
				}
			case <-time.After(testWait):
				t.Fatalf("no conn of %s reached the handler", tt.target)
			}
			client.Close()
		}
	})
}

func TestSystemTCPListenFailureFailsServe(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		prev := listenSystemTCP
		t.Cleanup(func() { listenSystemTCP = prev })
		listenSystemTCP = func(netip.AddrPort) (net.Listener, error) { return nil, errors.New("no listening here") }
		dev := &fakeDevice{closed: make(chan struct{}), events: make(chan tun.Event)}
		err := Serve(context.Background(), dev, testEcho, Options{Stack: st, Addresses: testAddresses})
		if err == nil || !strings.Contains(err.Error(), "no listening here") {
			t.Fatalf("Serve = %v, want the listen error", err)
		}
	})
}

func TestSystemTCPThatNeverAnswersResetsTheClient(t *testing.T) {
	testSystemStacks(t, func(t *testing.T, st Stack) {
		prevTimeout, prevListen := systemAcceptTimeout, testSystemListen
		t.Cleanup(func() { systemAcceptTimeout, testSystemListen = prevTimeout, prevListen })
		systemAcceptTimeout = 300 * time.Millisecond
		// A listener the client stack does not hold never sees the SYNs to the device's address, which the client stack resets.
		testSystemListen = func(*netstack.Net) func(netip.AddrPort) (net.Listener, error) {
			return func(netip.AddrPort) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
		}
		errs := make(chan error, 1)
		env := testServeWith(t, Options{Stack: st, Addresses: testAddresses}, netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			_, err := netflow.Accept(f)
			errs <- err
		}))
		env.dialTCPRefused(t, "192.0.2.1:80")
		select {
		case err := <-errs:
			if err == nil || !strings.Contains(err.Error(), "did not complete the handshake") {
				t.Fatalf("Accept = %v, want it to fail as the system never answered", err)
			}
		case <-time.After(testWait):
			t.Fatal("the handler never returned from Accept")
		}
	})
}

// TestSystemConnTellsTheConnItRelays checks that the conn of a flow leads to the socket of the system, which a relay can splice, and still says the addresses of the flow.
func TestSystemConnTellsTheConnItRelays(t *testing.T) {
	socket, peer := net.Pipe()
	defer peer.Close()
	defer socket.Close()
	local, remote := &net.TCPAddr{Port: 1}, &net.TCPAddr{Port: 2}
	var conn net.Conn = &systemConn{Conn: socket, local: local, remote: remote}
	relayed, ok := conn.(interface{ RelayConn() net.Conn })
	if !ok || relayed.RelayConn() != socket {
		t.Fatal("RelayConn does not return the socket")
	}
	if conn.LocalAddr() != local || conn.RemoteAddr() != remote {
		t.Fatalf("addresses %v, %v; want %v, %v", conn.LocalAddr(), conn.RemoteAddr(), local, remote)
	}
}
