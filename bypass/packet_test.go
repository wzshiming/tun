package bypass

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"
)

var _ netflow.PacketListener = (*PacketListener)(nil)

// ttWait bounds how long a test waits for something that should happen at once.
const ttWait = 5 * time.Second

// ttPacketListener wires newPacketListener to the fakes over capture, so a bound socket is a bind call and a plain one is none.
func ttPacketListener(capture func() netset.Prefixes, l *ttLookup, b *ttBinder) *PacketListener {
	return newPacketListener(capture, newListenConfig(capture, l.lookup, b.bind, ttNow, &ttChanges{}))
}

// ttSkipWithoutIPv6 skips a test that needs an IPv6 socket on a host that cannot open one.
func ttSkipWithoutIPv6(t *testing.T) {
	t.Helper()
	conn, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 here: %v", err)
	}
	conn.Close()
}

func TestPacketListenerBindsTheSocketOnlyForACapturedFirstDestination(t *testing.T) {
	captured := netset.PrefixesOf(netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32"))
	captured4 := netset.PrefixesOf(netip.MustParsePrefix("192.0.2.0/24"))
	for _, scenario := range []struct {
		name, network, destination string
		capture                    netset.Prefixes
		// bound tells whether the socket is bound, and ipv6 its family when it is.
		bound, ipv6 bool
	}{
		{name: "udp to IPv4", network: "udp", destination: "192.0.2.1:9", capture: captured, bound: true},
		{name: "udp4 to IPv4", network: "udp4", destination: "192.0.2.1:9", capture: captured, bound: true},
		{name: "udp to IPv6", network: "udp", destination: "[2001:db8::1]:9", capture: captured, bound: true, ipv6: true},
		{name: "udp6 to IPv6", network: "udp6", destination: "[2001:db8::1]:9", capture: captured, bound: true, ipv6: true},
		{name: "outside capture", network: "udp", destination: "198.51.100.1:9", capture: captured4},
		{name: "loopback", network: "udp", destination: "127.0.0.1:9", capture: ttCaptureAll},
		{name: "IPv6 loopback", network: "udp", destination: "[::1]:9", capture: ttCaptureAll},
		{name: "link-local", network: "udp", destination: "169.254.1.1:9", capture: ttCaptureAll},
		{name: "multicast", network: "udp", destination: "224.0.0.251:5353", capture: ttCaptureAll},
		{name: "unspecified", network: "udp", destination: "0.0.0.0:9", capture: ttCaptureAll},
		{name: "empty capture", network: "udp", destination: "192.0.2.1:9"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			destination := netip.MustParseAddrPort(scenario.destination)
			if destination.Addr().Is6() {
				ttSkipWithoutIPv6(t)
			}
			l, b := &ttLookup{}, &ttBinder{}
			conn, err := ttPacketListener(ttFixed(scenario.capture), l, b).ListenPacket(t.Context(), scenario.network, ":0")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if len(b.calls) != 0 {
				t.Fatalf("bind calls %+v before the first datagram, want none", b.calls)
			}
			// The destination may be unroutable here; only the socket it opens matters, which the second datagram does not change.
			conn.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(destination))
			if port := conn.LocalAddr().(*net.UDPAddr).Port; port == 0 {
				t.Fatalf("local address %v after the first datagram, want an open socket", conn.LocalAddr())
			}
			if destination.Addr().Is4() {
				conn.WriteTo([]byte("x"), ttUDPEcho(t))
			}
			var want []bool
			if scenario.bound {
				want = []bool{scenario.ipv6}
			}
			var got []bool
			for _, call := range b.calls {
				got = append(got, call.ipv6)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("bound socket families (ipv6) %v, want %v", got, want)
			}
		})
	}
}

// The capture is read at each session's first datagram, so sessions follow a TUN whose routes change while the listener lives.
func TestPacketListenerReadsTheCaptureAtTheFirstDatagram(t *testing.T) {
	var capture netset.Prefixes
	l, b := &ttLookup{}, &ttBinder{}
	listener := ttPacketListener(func() netset.Prefixes { return capture }, l, b)
	before, err := listener.ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	capture = netset.PrefixesOf(netip.MustParsePrefix("192.0.2.0/24"))
	before.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:9")))
	if len(b.calls) != 1 {
		t.Fatalf("bind calls %+v for a session opened before its destination was captured and written to after, want one", b.calls)
	}
	capture = netset.Prefixes{}
	after, err := listener.ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	after.WriteTo([]byte("x"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:9")))
	if len(b.calls) != 1 {
		t.Fatalf("bind calls %+v once the capture is empty again, want still one", b.calls)
	}
}

func TestPacketListenerFamilyFollowsTheFirstDestination(t *testing.T) {
	conn, err := NewPacketListener(ttFixed(netset.Prefixes{})).ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ttAssertFullCone(t, conn)
	if ip := conn.LocalAddr().(*net.UDPAddr).IP; ip.To4() == nil {
		t.Fatalf("local address %v after an IPv4 destination, want an IPv4 socket", conn.LocalAddr())
	}
}

// Loopback stays a plain full cone socket even when the capture takes everything, so it works on a host without a default route.
func TestPacketListenerKeepsLoopbackAPlainFullConeSocketWhenEverythingIsCaptured(t *testing.T) {
	conn, err := NewPacketListener(ttFixed(ttCaptureAll)).ListenPacket(t.Context(), "udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ttAssertFullCone(t, conn)
}

func TestPacketListenerRefusesANetworkOtherThanUDP(t *testing.T) {
	for _, network := range []string{"tcp", "ip4:icmp", "unixgram", ""} {
		conn, err := NewPacketListener(ttFixed(ttCaptureAll)).ListenPacket(t.Context(), network, ":0")
		var unknown net.UnknownNetworkError
		if !errors.As(err, &unknown) {
			if conn != nil {
				conn.Close()
			}
			t.Errorf("ListenPacket(%q) error = %v, want net.UnknownNetworkError", network, err)
		}
	}
}

func TestPacketListenerSessionBeforeItsFirstDatagram(t *testing.T) {
	conn, err := NewPacketListener(ttFixed(ttCaptureAll)).ListenPacket(t.Context(), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	if addr := conn.LocalAddr(); addr == nil {
		t.Fatal("LocalAddr = nil before the first datagram, want an address")
	}
	conn.SetDeadline(time.Time{})
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})
	read := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 8))
		read <- err
	}()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ReadFrom after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(ttWait):
		t.Fatalf("ReadFrom still blocked %v after Close", ttWait)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
	if _, err := conn.WriteTo([]byte("x"), ttUDPEcho(t)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo after Close = %v, want net.ErrClosed", err)
	}
}

// The socket outlives the context ListenPacket was called with, as the session does.
func TestPacketListenerSessionOutlivesTheContextItWasListenedWith(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	conn, err := NewPacketListener(ttFixed(netset.Prefixes{})).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	ttAssertFullCone(t, conn)
}

// ttAssertFullCone reads from conn before it writes to two echo servers, and wants each echo back from its source.
func ttAssertFullCone(t *testing.T, conn net.PacketConn) {
	t.Helper()
	type echo struct {
		payload string
		source  net.Addr
		err     error
	}
	echoes := make(chan echo, 2)
	go func() {
		buf := make([]byte, 64)
		for range 2 {
			n, source, err := conn.ReadFrom(buf)
			echoes <- echo{payload: string(buf[:n]), source: source, err: err}
		}
	}()
	want := map[string]string{}
	for _, payload := range []string{"first", "second"} {
		echo := ttUDPEcho(t)
		want[echo.String()] = payload
		if _, err := conn.WriteTo([]byte(payload), echo); err != nil {
			t.Fatalf("write to %s: %v", echo, err)
		}
	}
	conn.SetReadDeadline(time.Now().Add(ttWait))
	got := map[string]string{}
	for range want {
		var e echo
		select {
		case e = <-echoes:
		case <-time.After(ttWait):
			t.Fatalf("no echo within %v, got %v, want %v", ttWait, got, want)
		}
		if e.err != nil {
			t.Fatalf("read echoes %v: %v, want %v", got, e.err, want)
		}
		udp, ok := e.source.(*net.UDPAddr)
		if !ok {
			t.Fatalf("echo source %v is a %T, want a *net.UDPAddr", e.source, e.source)
		}
		got[udp.String()] = e.payload
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("echoes by source %v, want %v", got, want)
	}
}

// ttUDPEcho serves a UDP echo on IPv4 loopback until the test ends and returns its address.
func ttUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, source, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo(buf[:n], source)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}
