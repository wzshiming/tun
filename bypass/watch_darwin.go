//go:build darwin

package bypass

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// openRouteEvents reads the routing socket, which announces every route and interface change.
func openRouteEvents() (routeEvents, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("setnonblock", err)
	}
	// A non-blocking descriptor goes to the runtime poller, so reads park the goroutine rather than a thread.
	return &darwinEvents{f: os.NewFile(uintptr(fd), "route"), buf: make([]byte, 1<<16)}, nil
}

type darwinEvents struct {
	f   *os.File
	buf []byte
}

// wait returns at the next message that may move a default route, skipping the rest, such as RTM_GET replies, neighbour and multicast ones.
func (e *darwinEvents) wait() error {
	for {
		n, err := e.f.Read(e.buf)
		if err != nil {
			if errors.Is(err, unix.ENOBUFS) {
				return nil
			}
			return err
		}
		if isRouteChange(e.buf[:n]) {
			return nil
		}
	}
}

// isRouteChange reports whether msg, one routing socket message, adds, deletes or changes a route, or changes an interface or its addresses.
func isRouteChange(msg []byte) bool {
	// struct rt_msghdr and its kin begin with u_short msglen, u_char version, u_char type.
	if len(msg) < 4 || msg[2] != unix.RTM_VERSION {
		return false
	}
	switch msg[3] {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_IFINFO, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return true
	}
	return false
}
