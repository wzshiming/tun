//go:build darwin || linux

package frame

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ttSocketPair returns both ends of a connected AF_UNIX stream socket pair whose I/O fails after 30 s.
func ttSocketPair(t *testing.T) (a, b *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	var conns [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), fmt.Sprintf("tt-socketpair-%d", i))
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatalf("FileConn: %v", err)
		}
		t.Cleanup(func() { c.Close() })
		uc, ok := c.(*net.UnixConn)
		if !ok {
			t.Fatalf("FileConn returned %T, want *net.UnixConn", c)
		}
		if err := uc.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		conns[i] = uc
	}
	return conns[0], conns[1]
}

// ttSend runs WriteFile on its own goroutine so a frame larger than the socket buffer cannot deadlock the test.
func ttSend(conn *net.UnixConn, v any, f *os.File) <-chan error {
	sent := make(chan error, 1)
	go func() { sent <- WriteFile(conn, v, f) }()
	return sent
}

func ttWaitSent(t *testing.T, sent <-chan error) {
	t.Helper()
	select {
	case err := <-sent:
		if err != nil {
			t.Errorf("WriteFile: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Error("WriteFile did not return within 30s")
	}
}

func TestFilePassesTheDescriptor(t *testing.T) {
	recv, send := ttSocketPair(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()
	want := ttValue{Name: "utun9", MTU: 1500}
	sent := ttSend(send, want, r)
	var got ttValue
	f, err := ReadFile(recv, &got)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	ttWaitSent(t, sent)
	if got.Name != want.Name || got.MTU != want.MTU {
		t.Errorf("ReadFile = %+v, want %+v", got, want)
	}
	if f == nil {
		t.Fatal("ReadFile returned no file for a frame that carried one")
	}
	defer f.Close()
	if flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("received descriptor F_GETFD = %#x, %v; want FD_CLOEXEC set so child processes do not inherit it", flags, err)
	}

	const msg = "bytes through the passed descriptor"
	if _, err := io.WriteString(w, msg); err != nil {
		t.Fatalf("write to the pipe: %v", err)
	}
	read := make(chan string, 1)
	go func() {
		buf := make([]byte, len(msg))
		n, _ := io.ReadFull(f, buf)
		read <- string(buf[:n])
	}()
	select {
	case data := <-read:
		if data != msg {
			t.Errorf("read %q from the received file, want %q", data, msg)
		}
	case <-time.After(30 * time.Second):
		t.Error("nothing arrived through the received file within 30s")
	}
}

func TestFileWithoutDescriptor(t *testing.T) {
	recv, send := ttSocketPair(t)
	// Larger than ReadFile's first read, so the rest comes from the stream.
	want := strings.Repeat("a", 10000)
	sent := ttSend(send, want, nil)
	var got string
	f, err := ReadFile(recv, &got)
	ttWaitSent(t, sent)
	if f != nil {
		f.Close()
		t.Error("ReadFile returned a file for a frame that carried none")
	}
	if err != nil || got != want {
		t.Errorf("ReadFile = %d bytes, %v; want %d bytes", len(got), err, len(want))
	}
}
