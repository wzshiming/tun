//go:build linux

// Package netlink configures interfaces and queries routes over NETLINK_ROUTE, so no ip(8) command is needed.
package netlink

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// AddAddress adds p to the interface index, failing with EEXIST when it holds p already.
func AddAddress(index int, p netip.Prefix) error {
	family, addr := familyOf(p.Addr())
	b := make([]byte, unix.SizeofIfAddrmsg)
	b[0] = family
	b[1] = byte(p.Bits())
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	b = appendAttr(b, unix.IFA_LOCAL, addr)
	b = appendAttr(b, unix.IFA_ADDRESS, addr)
	return modify(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, b)
}

// DeleteAddress deletes p from the interface index, failing with EADDRNOTAVAIL when it does not hold p.
func DeleteAddress(index int, p netip.Prefix) error {
	family, addr := familyOf(p.Addr())
	b := make([]byte, unix.SizeofIfAddrmsg)
	b[0] = family
	b[1] = byte(p.Bits())
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	b = appendAttr(b, unix.IFA_LOCAL, addr)
	return modify(unix.RTM_DELADDR, 0, b)
}

// SetMTU sets the MTU of the interface index.
func SetMTU(index int, mtu int) error {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	b = appendAttr(b, unix.IFLA_MTU, binary.NativeEndian.AppendUint32(nil, uint32(mtu)))
	return modify(unix.RTM_NEWLINK, 0, b)
}

// SetUp brings the interface index up.
func SetUp(index int) error {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], unix.IFF_UP)
	binary.NativeEndian.PutUint32(b[12:], unix.IFF_UP)
	return modify(unix.RTM_NEWLINK, 0, b)
}

// AddRoute adds a route to p out of the interface index to table, failing with EEXIST when the table holds one already.
func AddRoute(index int, p netip.Prefix, table int) error {
	return modify(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, routeMsg(index, p, table))
}

// DeleteRoute deletes the route to p out of the interface index from table, failing with ESRCH when the table holds none.
func DeleteRoute(index int, p netip.Prefix, table int) error {
	return modify(unix.RTM_DELROUTE, 0, routeMsg(index, p, table))
}

// routeMsg returns the message of a route to p out of the interface index in table, as ip route add makes it without a gateway.
func routeMsg(index int, p netip.Prefix, table int) []byte {
	family, addr := familyOf(p.Addr())
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = family
	b[1] = byte(p.Bits())
	b[5] = unix.RTPROT_BOOT
	// ip route add without a gateway: link scope for IPv4, universe for IPv6.
	if family == unix.AF_INET {
		b[6] = unix.RT_SCOPE_LINK
	}
	b[7] = unix.RTN_UNICAST
	if table < 256 {
		b[4] = byte(table)
	} else {
		b[4] = unix.RT_TABLE_UNSPEC
	}
	b = appendAttr(b, unix.RTA_TABLE, binary.NativeEndian.AppendUint32(nil, uint32(table)))
	b = appendAttr(b, unix.RTA_DST, addr[:])
	b = appendAttr(b, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(index)))
	return b
}

// Route is the routing entry the kernel matched for a destination.
type Route struct {
	// Bits is the length of the matched prefix: 0 for a default route.
	Bits int
	Type int
	// Index is the interface the route leaves through, 0 when it names none, as a multipath route does.
	Index int
}

// RouteGet asks the kernel which entry routes packets to dst, as an unmarked socket of this host would send them, with policy rules applied.
// On a kernel older than 4.13, which ignores RTM_F_FIB_MATCH, Bits is dst's full length.
func RouteGet(dst netip.Addr) (Route, error) {
	family, addr := familyOf(dst)
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = family
	b[1] = byte(dst.BitLen())
	binary.NativeEndian.PutUint32(b[8:], unix.RTM_F_FIB_MATCH)
	b = appendAttr(b, unix.RTA_DST, addr)
	msgs, err := request(unix.RTM_GETROUTE, 0, b)
	if err != nil {
		return Route{}, err
	}
	for _, m := range msgs {
		if m.Header.Type == unix.RTM_NEWROUTE {
			return parseRoute(m.Data)
		}
	}
	return Route{}, errors.New("netlink: no route in the reply")
}

func parseRoute(data []byte) (Route, error) {
	if len(data) < unix.SizeofRtMsg {
		return Route{}, errors.New("netlink: short route message")
	}
	r := Route{Bits: int(data[1]), Type: int(data[7])}
	for typ, value := range attrs(data[unix.SizeofRtMsg:]) {
		if typ == unix.RTA_OIF && len(value) == 4 {
			r.Index = int(binary.NativeEndian.Uint32(value))
		}
	}
	return r, nil
}

func familyOf(a netip.Addr) (byte, []byte) {
	if a.Is4() {
		b := a.As4()
		return unix.AF_INET, b[:]
	}
	b := a.As16()
	return unix.AF_INET6, b[:]
}

func align(n int) int { return (n + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1) }

// appendAttr appends the route attribute typ holding value, padded to the netlink alignment.
func appendAttr(b []byte, typ uint16, value []byte) []byte {
	n := unix.SizeofRtAttr + len(value)
	b = binary.NativeEndian.AppendUint16(b, uint16(n))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, value...)
	return append(b, make([]byte, align(n)-n)...)
}

// attrs yields the route attributes in b, stopping at a malformed one.
func attrs(b []byte) func(yield func(uint16, []byte) bool) {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= unix.SizeofRtAttr {
			n := int(binary.NativeEndian.Uint16(b))
			if n < unix.SizeofRtAttr || n > len(b) {
				return
			}
			if !yield(binary.NativeEndian.Uint16(b[2:])&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER), b[unix.SizeofRtAttr:n]) {
				return
			}
			b = b[min(align(n), len(b)):]
		}
	}
}

// modify sends a change request and waits for the kernel's acknowledgement.
func modify(typ uint16, flags uint16, body []byte) error {
	_, err := request(typ, flags|unix.NLM_F_ACK, body)
	return err
}

var seq atomic.Uint32

// request sends one message and returns the replies to it, up to the acknowledgement or the first reply when none is asked for.
func request(typ uint16, flags uint16, body []byte) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, os.NewSyscallError("bind", err)
	}
	n := seq.Add(1)
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	binary.NativeEndian.PutUint32(msg[0:], uint32(unix.SizeofNlMsghdr+len(body)))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(msg[8:], n)
	msg = append(msg, body...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, os.NewSyscallError("sendto", err)
	}
	var replies []syscall.NetlinkMessage
	buf := make([]byte, 1<<16)
	for {
		nr, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, os.NewSyscallError("recvfrom", err)
		}
		// The messages keep slices of what they were parsed from, which the next receive into buf would overwrite.
		msgs, err := syscall.ParseNetlinkMessage(bytes.Clone(buf[:nr]))
		if err != nil {
			return nil, fmt.Errorf("netlink: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Seq != n {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("netlink: short error message")
				}
				if errno := -int32(binary.NativeEndian.Uint32(m.Data)); errno != 0 {
					return nil, fmt.Errorf("netlink: %w", unix.Errno(errno))
				}
				return replies, nil
			case unix.NLMSG_DONE:
				return replies, nil
			}
			replies = append(replies, m)
			if flags&unix.NLM_F_ACK == 0 && m.Header.Flags&unix.NLM_F_MULTI == 0 {
				return replies, nil
			}
		}
	}
}
