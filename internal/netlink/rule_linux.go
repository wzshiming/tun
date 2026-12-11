//go:build linux

package netlink

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Rule is a policy routing rule that sends the lookups it matches to a table, as ip-rule(8) adds one.
type Rule struct {
	// IPv6 picks the family the rule is of.
	IPv6 bool
	// Priority orders the rule among the others, lower first.
	Priority int
	// Src, when valid, matches the lookups whose source address it holds.
	// An IPv6 one also matches a lookup with no source address yet when the address the route found would give lies in it.
	Src netip.Prefix
	// IIF, when set, matches the lookups of packets that come in on that interface: "lo" for those of this host's own sockets.
	IIF string
	// Invert matches the lookups the selectors above do not.
	Invert bool
	// Table is the table the lookup goes to.
	Table int
	// SuppressPrefixlen, unless negative, refuses a route the table gives whose prefix is no longer, so that the lookup goes on to the next rule.
	SuppressPrefixlen int
}

// AddRule adds r, failing with EEXIST when the same rule is there already.
func AddRule(r Rule) error {
	return modify(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, r.message())
}

// DeleteRule deletes r, failing with ENOENT when there is none.
func DeleteRule(r Rule) error {
	return modify(unix.RTM_DELRULE, 0, r.message())
}

// message is r as the body of a rule request: struct fib_rule_hdr, which has struct rtmsg's layout, and its attributes.
func (r Rule) message() []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = unix.AF_INET
	if r.IPv6 {
		b[0] = unix.AF_INET6
	}
	// The action sits where rtmsg keeps the type.
	b[7] = unix.FR_ACT_TO_TBL
	var flags uint32
	if r.Invert {
		flags |= unix.FIB_RULE_INVERT
	}
	if r.Src.IsValid() {
		b[2] = byte(r.Src.Bits())
		b = appendAttr(b, unix.FRA_SRC, r.Src.Masked().Addr().AsSlice())
		// Without it an IPv6 rule with a source never matches a lookup that has none yet, as a socket's first one does.
		if r.IPv6 {
			flags |= unix.FIB_RULE_FIND_SADDR
		}
	}
	binary.NativeEndian.PutUint32(b[8:], flags)
	if r.IIF != "" {
		b = appendAttr(b, unix.FRA_IIFNAME, append([]byte(r.IIF), 0))
	}
	if r.SuppressPrefixlen >= 0 {
		b = appendAttr(b, unix.FRA_SUPPRESS_PREFIXLEN, binary.NativeEndian.AppendUint32(nil, uint32(r.SuppressPrefixlen)))
	}
	if r.Table < 256 {
		b[4] = byte(r.Table)
	}
	b = appendAttr(b, unix.FRA_TABLE, binary.NativeEndian.AppendUint32(nil, uint32(r.Table)))
	b = appendAttr(b, unix.FRA_PRIORITY, binary.NativeEndian.AppendUint32(nil, uint32(r.Priority)))
	return b
}

// TableHasRoutes reports whether table holds a route of the family other than those out of the interface except; a route of several next hops counts whichever they are.
func TableHasRoutes(ipv6 bool, table, except int) (bool, error) {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = unix.AF_INET
	if ipv6 {
		b[0] = unix.AF_INET6
	}
	msgs, err := request(unix.RTM_GETROUTE, unix.NLM_F_DUMP, b)
	if err != nil {
		return false, err
	}
	for _, m := range msgs {
		// A kernel without the family's routing answers with the dump of every family.
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg || m.Data[0] != b[0] {
			continue
		}
		// RTA_TABLE holds a table number of 256 or more, which the one byte of rtmsg cannot.
		got, oif := int(m.Data[4]), 0
		for typ, value := range attrs(m.Data[unix.SizeofRtMsg:]) {
			switch {
			case typ == unix.RTA_TABLE && len(value) == 4:
				got = int(binary.NativeEndian.Uint32(value))
			case typ == unix.RTA_OIF && len(value) == 4:
				oif = int(binary.NativeEndian.Uint32(value))
			}
		}
		if got == table && (oif == 0 || oif != except) {
			return true, nil
		}
	}
	return false, nil
}
