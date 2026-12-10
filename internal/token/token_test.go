package token

import (
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ttListen returns a loopback listener whose connections presenting token within timeout Accept sends to the returned channel.
func ttListen(t *testing.T, token string, timeout time.Duration) (net.Listener, <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		ln.Close()
	})
	found := make(chan net.Conn)
	go Accept(ln, token, timeout, found, done)
	return ln, found
}

func ttNew(t *testing.T) string {
	t.Helper()
	token, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestAcceptRejectsWrongToken(t *testing.T) {
	token := ttNew(t)
	ln, found := ttListen(t, token, 10*time.Second)
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(strings.Repeat("0", len(token))))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read after a wrong token = %v, want EOF from the closed connection", err)
	}
	select {
	case <-found:
		t.Error("Accept accepted a connection with a wrong token")
	default:
	}
}

func TestAcceptAcceptsRightToken(t *testing.T) {
	token := ttNew(t)
	ln, found := ttListen(t, token, 10*time.Second)
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(token))
	select {
	case conn := <-found:
		conn.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not accept the right token within 5s")
	}
}

func TestAcceptDropsASilentConnectionAndKeepsWaiting(t *testing.T) {
	token := ttNew(t)
	ln, found := ttListen(t, token, 100*time.Millisecond)
	silent, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	silent.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read on a connection that never sent the token = %v, want EOF once the deadline dropped it", err)
	}
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(token))
	select {
	case conn := <-found:
		conn.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("Accept stopped waiting after dropping the silent connection")
	}
}

func TestNewIs64HexChars(t *testing.T) {
	a, b := ttNew(t), ttNew(t)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(a) || a == b {
		t.Errorf("New = %q, %q, want two different 64-char hex strings", a, b)
	}
}
