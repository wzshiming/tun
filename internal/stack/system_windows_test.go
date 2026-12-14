package stack

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func receiveBufferOf(t *testing.T, c syscall.Conn) int {
	t.Helper()
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		n, gerr = syscall.GetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return n
}

// TestSystemTCPConnectionsTakeTheReceiveBuffer checks that the connections the system TCP's listener accepts have systemReceiveBuffer, which keeps Windows' auto-tuning off their window.
func TestSystemTCPConnectionsTakeTheReceiveBuffer(t *testing.T) {
	ln, err := listenSystemTCP(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if n := receiveBufferOf(t, a.(*net.TCPConn)); n != systemReceiveBuffer {
		t.Fatalf("accepted connection has SO_RCVBUF %d, want %d", n, systemReceiveBuffer)
	}
}
