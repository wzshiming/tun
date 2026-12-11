// Package routesock reads the routing socket for the messages that tell a route or an interface changed.
package routesock

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Monitor reads the routing socket, which announces every route and interface change.
type Monitor struct {
	f   *os.File
	buf []byte
}

// Subscribe opens the routing socket.
func Subscribe() (*Monitor, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("setnonblock", err)
	}
	// A non-blocking descriptor goes to the runtime poller, so reads park the goroutine rather than a thread, and Close wakes a pending Wait.
	return &Monitor{f: os.NewFile(uintptr(fd), "route"), buf: make([]byte, 1<<16)}, nil
}

// Wait returns at the next message that may move a default route, skipping the rest, such as RTM_GET replies, neighbour and multicast ones;
// a socket buffer overrun, which drops messages, counts as one.
func (m *Monitor) Wait() error {
	for {
		n, err := m.f.Read(m.buf)
		if err != nil {
			if errors.Is(err, unix.ENOBUFS) {
				return nil
			}
			return err
		}
		if isRouteChange(m.buf[:n]) {
			return nil
		}
	}
}

// Close ends the subscription, failing a pending Wait.
func (m *Monitor) Close() error { return m.f.Close() }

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
