//go:build darwin || linux

package tunhelper

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// maxFiles is the most descriptors a frame carries.
const maxFiles = 16

// writeFiles writes v's frame to conn with the descriptors of files attached, in order, at most maxFiles of them.
func writeFiles(conn *net.UnixConn, v any, files []*os.File) error {
	if len(files) > maxFiles {
		return fmt.Errorf("frame: %d descriptors, more than %d", len(files), maxFiles)
	}
	b, err := appendFrame(nil, v)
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

// readFiles reads a frame from conn into v and returns the descriptors that came with it, close-on-exec, in order, up to maxFiles of them.
// It closes every descriptor received when it fails.
func readFiles(conn *net.UnixConn, v any) ([]*os.File, error) {
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*maxFiles))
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
		err = readFrame(io.MultiReader(bytes.NewReader(buf[:n]), conn), v)
	}
	if err != nil {
		for _, f := range files {
			f.Close()
		}
		return nil, err
	}
	return files, nil
}
