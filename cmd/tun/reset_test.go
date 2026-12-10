package main

import (
	"context"
	"errors"
	"net"
	"testing"
)

// testNet dials TCP and listens UDP on loopback, whatever address it is asked for, keeping the family.
type testNet struct{ t *testing.T }

func (n testNet) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	n.t.Cleanup(func() { ln.Close() })
	go func() {
		if c, err := ln.Accept(); err == nil {
			n.t.Cleanup(func() { c.Close() })
		}
	}()
	return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
}

func (n testNet) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
}

func TestTrackerClosesOnlyTheChangedFamily(t *testing.T) {
	tr := &tracker{Dialer: testNet{t}, ListenConfig: testNet{t}}
	ctx := t.Context()
	tcp4, err := tr.DialContext(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp4.Close()
	udp4, err := tr.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp4.Close()
	udp6, err := tr.ListenPacket(ctx, "udp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer udp6.Close()

	if n := tr.closeFamily(true); n != 1 {
		t.Errorf("closeFamily(IPv6) closed %d, want 1", n)
	}
	if _, err := udp6.WriteTo([]byte("x"), udp6.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("IPv6 packet conn write after closeFamily(IPv6) = %v, want net.ErrClosed", err)
	}
	if _, err := udp4.WriteTo([]byte("x"), udp4.LocalAddr()); err != nil {
		t.Errorf("IPv4 packet conn write after closeFamily(IPv6) = %v, want it still open", err)
	}

	if n := tr.closeFamily(false); n != 2 {
		t.Errorf("closeFamily(IPv4) closed %d, want 2", n)
	}
	if _, err := tcp4.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("TCP write after closeFamily(IPv4) = %v, want net.ErrClosed", err)
	}
	if n := tr.closeFamily(false); n != 0 {
		t.Errorf("closeFamily(IPv4) again closed %d, want 0: closed conns stay tracked", n)
	}
}

func TestTrackerForgetsConnsClosedByTheirHandler(t *testing.T) {
	tr := &tracker{Dialer: testNet{t}, ListenConfig: testNet{t}}
	conn, err := tr.DialContext(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := tr.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	pc.Close()
	if n := len(tr.conns); n != 0 {
		t.Errorf("tracker holds %d conns after both were closed, want 0", n)
	}
}

func TestTrackedConnPassesHalfCloseOn(t *testing.T) {
	tr := &tracker{Dialer: testNet{t}}
	conn, err := tr.DialContext(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", conn)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Errorf("CloseWrite = %v, want nil", err)
	}
}

func TestIsIPv6(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want bool
	}{
		{&net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5}, false},
		{&net.UDPAddr{IP: net.IPv6loopback, Port: 5}, true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:1.2.3.4"), Port: 5}, false},
		{&net.UDPAddr{IP: net.IPv6zero, Port: 5}, true},
		{nil, false},
	} {
		if got := isIPv6(tc.addr); got != tc.want {
			t.Errorf("isIPv6(%v) = %t, want %t", tc.addr, got, tc.want)
		}
	}
}
