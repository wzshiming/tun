//go:build linux

package bypass

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// SO_BINDTODEVICE needs no privilege since Linux 5.7.
var bindDefault bindFunc = func(c syscall.RawConn, iface boundIface, _ bool) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = unix.BindToDevice(int(fd), iface.Name)
	}); cerr != nil {
		return cerr
	}
	return os.NewSyscallError("setsockopt", err)
}
