//go:build linux

package netlink

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// RouteGroups are the multicast groups announcing what decides the route to a destination: links, IPv4 and IPv6 routes, and policy rules.
const RouteGroups = unix.RTMGRP_LINK | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE |
	unix.RTMGRP_IPV4_RULE | 1<<(unix.RTNLGRP_IPV6_RULE-1)

// Monitor receives what the kernel announces to the NETLINK_ROUTE multicast groups it joined, in the network namespace of the thread that made it.
type Monitor struct {
	f   *os.File
	buf []byte
}

// Subscribe joins the NETLINK_ROUTE multicast groups, a mask of RTMGRP_ bits.
func Subscribe(groups uint32) (*Monitor, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	// A non-blocking descriptor goes to the runtime poller, so Close wakes a pending Wait.
	return &Monitor{f: os.NewFile(uintptr(fd), "netlink"), buf: make([]byte, 1<<16)}, nil
}

// Wait blocks until the kernel announces something; a socket buffer overrun, which drops announcements, counts as one.
func (m *Monitor) Wait() error {
	_, err := m.f.Read(m.buf)
	if errors.Is(err, syscall.ENOBUFS) {
		return nil
	}
	return err
}

// Close ends the subscription, failing a pending Wait.
func (m *Monitor) Close() error { return m.f.Close() }
