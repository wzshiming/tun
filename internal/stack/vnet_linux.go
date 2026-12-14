package stack

import (
	"os"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// vnetQueuesOf returns the queues of dev, a Linux TUN, that carry virtio-net headers: its File first, then those past it of a multi-queue TUN, as its Queues returns them, attached for the kernel to send packets to;
// nil when its File carries none. A queue left detached gets nothing, so one the stack is not to read stays out.
func vnetQueuesOf(dev wgtun.Device) []*os.File {
	f := dev.File()
	if f == nil || !isVnet(f) {
		return nil
	}
	queues := []*os.File{f}
	for _, q := range extraQueuesOf(dev) {
		if isVnet(q) && attachQueue(q) {
			queues = append(queues, q)
		}
	}
	return queues
}

// attachQueue attaches f, a queue of a multi-queue TUN, and reports whether it is.
func attachQueue(f *os.File) bool {
	rc, err := f.SyscallConn()
	if err != nil {
		return false
	}
	if cerr := rc.Control(func(fd uintptr) {
		var ifr *unix.Ifreq
		if ifr, err = unix.NewIfreq(""); err == nil {
			ifr.SetUint16(unix.IFF_ATTACH_QUEUE)
			err = unix.IoctlIfreq(int(fd), unix.TUNSETQUEUE, ifr)
		}
	}); cerr != nil {
		return false
	}
	return err == nil
}

// isVnet reports whether f is a TUN of IP packets that carry virtio-net headers.
func isVnet(f *os.File) bool {
	rc, err := f.SyscallConn()
	if err != nil {
		return false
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
	return ok
}

// extraQueuesOf returns the queues of a multi-queue TUN past its first, of the device dev is or wraps, as Unwrap returns it, that has a Queues method.
func extraQueuesOf(dev wgtun.Device) []*os.File {
	for d := dev; d != nil; {
		if q, ok := d.(interface{ Queues() []*os.File }); ok {
			return q.Queues()
		}
		u, ok := d.(interface{ Unwrap() wgtun.Device })
		if !ok {
			return nil
		}
		d = u.Unwrap()
	}
	return nil
}
