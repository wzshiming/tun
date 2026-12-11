//go:build windows

package bypass

import (
	"encoding/binary"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF from ws2ipdef.h, which golang.org/x/sys/windows lacks.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

var bindDefault bindFunc = func(c syscall.RawConn, iface boundIface, ipv6 bool) error {
	level, opt, value := windows.IPPROTO_IP, ipUnicastIf, htonl(uint32(iface.Index))
	if ipv6 {
		level, opt, value = windows.IPPROTO_IPV6, ipv6UnicastIf, uint32(iface.Index)
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), level, opt, int(value))
	}); cerr != nil {
		return cerr
	}
	return os.NewSyscallError("setsockopt", err)
}

func htonl(v uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return binary.NativeEndian.Uint32(b[:])
}
