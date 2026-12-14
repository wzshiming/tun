package stack

import (
	"os"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// vnetFileOf returns the file of dev if it is a Linux TUN that puts a virtio-net header in front of every packet, as wireguard-go opens one where the kernel offers offloads, or nil.
func vnetFileOf(dev wgtun.Device) *os.File {
	f := dev.File()
	if f == nil {
		return nil
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return nil
	}
	ok := false
	// Fd would put the file in blocking mode, which a Close does not wake.
	rc.Control(func(fd uintptr) {
		ifr, err := unix.NewIfreq("")
		if err != nil || unix.IoctlIfreq(int(fd), unix.TUNGETIFF, ifr) != nil {
			return
		}
		flags := ifr.Uint16()
		size, err := unix.IoctlGetInt(int(fd), unix.TUNGETVNETHDRSZ)
		ok = err == nil && size == vnetHdrLen && flags&unix.IFF_TUN != 0 && flags&unix.IFF_NO_PI != 0 && flags&unix.IFF_VNET_HDR != 0
	})
	if !ok {
		return nil
	}
	return f
}
