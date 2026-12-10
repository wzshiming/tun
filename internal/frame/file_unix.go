//go:build darwin || linux

package frame

import (
	"bytes"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// WriteFile writes v's frame to conn with f's descriptor attached, or without one when f is nil.
func WriteFile(conn *net.UnixConn, v any, f *os.File) error {
	b, err := Append(nil, v)
	if err != nil {
		return err
	}
	if f == nil {
		_, err := conn.Write(b)
		return err
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var n int
	// Unlike f.Fd, Control keeps the descriptor non-blocking, a flag the receiver shares.
	if cerr := rc.Control(func(fd uintptr) {
		n, _, err = conn.WriteMsgUnix(b, unix.UnixRights(int(fd)), nil)
	}); cerr != nil {
		return cerr
	}
	if err == nil && n < len(b) {
		_, err = conn.Write(b[n:])
	}
	return err
}

// ReadFile reads a frame from conn into v and returns the descriptor that came with it, close-on-exec, or nil when none did.
// It closes any descriptor received when it fails, and every one after the first.
func ReadFile(conn *net.UnixConn, v any) (*os.File, error) {
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	// A failed read may still have delivered descriptors, which must not leak.
	msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
	var f *os.File
	for _, m := range msgs {
		fds, rerr := unix.ParseUnixRights(&m)
		if perr == nil {
			perr = rerr
		}
		for _, fd := range fds {
			// On darwin, net sets close-on-exec only after a successful read.
			unix.CloseOnExec(fd)
			if f == nil {
				f = os.NewFile(uintptr(fd), "tun")
			} else {
				unix.Close(fd)
			}
		}
	}
	if err == nil {
		err = perr
	}
	if err == nil {
		err = Read(io.MultiReader(bytes.NewReader(buf[:n]), conn), v)
	}
	if err != nil {
		if f != nil {
			f.Close()
		}
		return nil, err
	}
	return f, nil
}
