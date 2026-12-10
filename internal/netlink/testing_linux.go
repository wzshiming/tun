//go:build linux

package netlink

import (
	"encoding/binary"
	"runtime"

	"golang.org/x/sys/unix"
)

// The helpers in this file build the network namespaces tests run in.

// InNewNetns runs fn on a thread moved to a new, empty network namespace and waits for it; the error says why none could be made.
// Sockets fn opens, and processes it starts, live in that namespace; goroutines it starts do not.
func InNewNetns(fn func()) error {
	errCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The thread never returns to the host namespace: it ends with the goroutine, still locked.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
		fn()
	}()
	if err := <-errCh; err != nil {
		return err
	}
	<-done
	return nil
}

// AddVeth creates the veth pair name and peer, both down.
func AddVeth(name, peer string) error {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = unix.AF_UNSPEC
	b = appendAttr(b, unix.IFLA_IFNAME, append([]byte(name), 0))
	peerInfo := appendAttr(make([]byte, unix.SizeofIfInfomsg), unix.IFLA_IFNAME, append([]byte(peer), 0))
	const vethInfoPeer = 1
	info := appendAttr(nil, unix.IFLA_INFO_KIND, []byte("veth"))
	info = appendAttr(info, unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, appendAttr(nil, vethInfoPeer|unix.NLA_F_NESTED, peerInfo))
	b = appendAttr(b, unix.IFLA_LINKINFO|unix.NLA_F_NESTED, info)
	return modify(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b)
}

// AddRule adds the policy rule "from all lookup table" at priority for the family, unix.AF_INET or unix.AF_INET6.
func AddRule(family byte, table, priority int) error {
	// struct fib_rule_hdr has struct rtmsg's layout; its action sits where rtmsg keeps the type.
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = family
	b[7] = unix.FR_ACT_TO_TBL
	b = appendAttr(b, unix.FRA_TABLE, binary.NativeEndian.AppendUint32(nil, uint32(table)))
	b = appendAttr(b, unix.FRA_PRIORITY, binary.NativeEndian.AppendUint32(nil, uint32(priority)))
	return modify(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b)
}
