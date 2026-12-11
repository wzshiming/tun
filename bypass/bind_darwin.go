//go:build darwin

package bypass

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

var bindDefault bindFunc = func(c syscall.RawConn, iface boundIface, ipv6 bool) error {
	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if ipv6 {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), level, opt, iface.Index)
	}); cerr != nil {
		return cerr
	}
	return os.NewSyscallError("setsockopt", err)
}
