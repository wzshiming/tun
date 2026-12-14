//go:build darwin || linux

package frame

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// MaxFiles is the most descriptors a frame carries.
const MaxFiles = 16

// WriteFile writes v's frame to conn with f's descriptor attached, or without one when f is nil.
func WriteFile(conn *net.UnixConn, v any, f *os.File) error {
	if f == nil {
		return WriteFiles(conn, v, nil)
	}
	return WriteFiles(conn, v, []*os.File{f})
}

// WriteFiles writes v's frame to conn with the descriptors of files attached, in order, at most MaxFiles of them.
func WriteFiles(conn *net.UnixConn, v any, files []*os.File) error {
	if len(files) > MaxFiles {
		return fmt.Errorf("frame: %d descriptors, more than %d", len(files), MaxFiles)
	}
	b, err := Append(nil, v)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		_, err := conn.Write(b)
		return err
	}
	fds := make([]int, 0, len(files))
	var n int
	var werr error
	var send func(rest []*os.File) error
	// Unlike f.Fd, Control keeps each descriptor non-blocking, a flag the receiver shares; the descriptors are sent from within every Control at once.
	send = func(rest []*os.File) error {
		if len(rest) == 0 {
			n, _, werr = conn.WriteMsgUnix(b, unix.UnixRights(fds...), nil)
			return nil
		}
		rc, rerr := rest[0].SyscallConn()
		if rerr != nil {
			return rerr
		}
		var inner error
		if cerr := rc.Control(func(fd uintptr) {
			fds = append(fds, int(fd))
			inner = send(rest[1:])
		}); cerr != nil {
			return cerr
		}
		return inner
	}
	if err := send(files); err != nil {
		return err
	}
	if werr == nil && n < len(b) {
		_, werr = conn.Write(b[n:])
	}
	return werr
}

// ReadFile reads a frame from conn into v and returns the descriptor that came with it, close-on-exec, or nil when none did.
// It closes any descriptor received when it fails, and every one after the first.
func ReadFile(conn *net.UnixConn, v any) (*os.File, error) {
	files, err := ReadFiles(conn, v)
	if err != nil || len(files) == 0 {
		return nil, err
	}
	for _, f := range files[1:] {
		f.Close()
	}
	return files[0], nil
}

// ReadFiles reads a frame from conn into v and returns the descriptors that came with it, close-on-exec, in order, up to MaxFiles of them.
// It closes every descriptor received when it fails.
func ReadFiles(conn *net.UnixConn, v any) ([]*os.File, error) {
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*MaxFiles))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	// A failed read may still have delivered descriptors, which must not leak.
	msgs, perr := unix.ParseSocketControlMessage(oob[:oobn])
	var files []*os.File
	for _, m := range msgs {
		fds, rerr := unix.ParseUnixRights(&m)
		if perr == nil {
			perr = rerr
		}
		for _, fd := range fds {
			// On darwin, net sets close-on-exec only after a successful read.
			unix.CloseOnExec(fd)
			files = append(files, os.NewFile(uintptr(fd), "tun"))
		}
	}
	if err == nil {
		err = perr
	}
	if err == nil {
		err = Read(io.MultiReader(bytes.NewReader(buf[:n]), conn), v)
	}
	if err != nil {
		for _, f := range files {
			f.Close()
		}
		return nil, err
	}
	return files, nil
}
