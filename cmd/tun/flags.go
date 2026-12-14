// The flags of this file are those tun and tproxy share beyond the relay flags of package github.com/wzshiming/netflow/flags: the file is the same in both commands, and a change to it is made to both.

package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// list is a flag of a list that is its defaults until a flag sets it.
// Each value is a comma-separated list of items, or "default" for the defaults; an empty value adds nothing, so that a list given only empty values is empty.
type list[T any] struct {
	defaults []T
	list     []T
	set      bool
	parse    func(string) (T, error)
}

// newPrefixList returns a list of CIDR prefixes and IP addresses, each for itself alone.
func newPrefixList(defaults []netip.Prefix) *list[netip.Prefix] {
	return &list[netip.Prefix]{defaults: slices.Clone(defaults), parse: parsePrefix}
}

func (l *list[T]) String() string {
	if l == nil {
		return ""
	}
	items := l.get()
	s := make([]string, len(items))
	for i, v := range items {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}

// Set adds the items of v to those of the flags before it, replacing the defaults.
func (l *list[T]) Set(v string) error {
	var add []T
	for _, item := range strings.Split(v, ",") {
		switch item = strings.TrimSpace(item); item {
		case "":
		case "default":
			add = append(add, l.defaults...)
		default:
			parsed, err := l.parse(item)
			if err != nil {
				return err
			}
			add = append(add, parsed)
		}
	}
	l.list = append(l.list, add...)
	l.set = true
	return nil
}

// get returns the list the flags gave, else the defaults.
func (l *list[T]) get() []T {
	if !l.set {
		return slices.Clone(l.defaults)
	}
	return slices.Clone(l.list)
}

func parsePrefix(s string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		addr, addrErr := netip.ParseAddr(s)
		if addrErr != nil {
			return netip.Prefix{}, err
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	return prefix, nil
}
