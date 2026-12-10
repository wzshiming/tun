//go:build linux

package bypass

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/netlink"
)

// DefaultInterface returns the interface holding the family's default route, or ErrNoDefaultRoute when there is none.
// It asks the kernel which route it would use to reach a public address, so policy rules and tables other than main count;
// when that route is not a default one, a capture route of a TUN for instance, or netlink fails, it reads the main table's default from /proc.
func DefaultInterface(ipv6 bool) (*net.Interface, error) {
	if iface, err := kernelDefault(ipv6); err == nil {
		return iface, nil
	}
	return procDefault(ipv6)
}

// Public addresses that stand for the Internet; asking the kernel for its route to them sends nothing.
var (
	probe4 = netip.MustParseAddr("1.1.1.1")
	probe6 = netip.MustParseAddr("2606:4700::1111")
)

// routeGet is netlink.RouteGet, a seam for tests.
var routeGet = netlink.RouteGet

// kernelDefault returns the interface of the default route the kernel picks for the family's probe address, rules applied.
func kernelDefault(ipv6 bool) (*net.Interface, error) {
	probe := probe4
	if ipv6 {
		probe = probe6
	}
	r, err := routeGet(probe)
	if err != nil {
		return nil, err
	}
	// A longer match is a route narrower than a default; a TUN's capture routes are, and bypass must not pick the TUN.
	if r.Bits != 0 || r.Type != unix.RTN_UNICAST || r.Index == 0 {
		return nil, fmt.Errorf("bypass: the kernel routes %s by %+v, not by a default route", probe, r)
	}
	iface, err := net.InterfaceByIndex(r.Index)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagLoopback != 0 {
		return nil, fmt.Errorf("bypass: the kernel routes %s out of loopback %s", probe, iface.Name)
	}
	return iface, nil
}

// procDefault returns the interface of the main table's default route of the family, read from /proc.
func procDefault(ipv6 bool) (*net.Interface, error) {
	file, parse := "route", parseRoute4
	if ipv6 {
		file, parse = "ipv6_route", parseRoute6
	}
	// /proc/net shows the namespace of the process's main thread, thread-self/net that of the calling thread; kernels before 3.17 have only the former.
	f, err := os.Open("/proc/thread-self/net/" + file)
	if errors.Is(err, fs.ErrNotExist) {
		f, err = os.Open("/proc/net/" + file)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	name, err := parse(f)
	if err != nil {
		return nil, err
	}
	return net.InterfaceByName(name)
}

// routeTable says where a /proc/net route table keeps the fields of a route.
type routeTable struct {
	fields, iface, flags, metric, metricBase int
	isDefault                                func(f []string) bool
}

var (
	route4 = routeTable{fields: 8, iface: 0, flags: 3, metric: 6, metricBase: 10, isDefault: func(f []string) bool {
		return f[1] == "00000000" && f[7] == "00000000"
	}}
	// The kernel keeps an unreachable IPv6 default route on lo.
	route6 = routeTable{fields: 10, iface: 9, flags: 8, metric: 5, metricBase: 16, isDefault: func(f []string) bool {
		return f[1] == "00" && f[9] != "lo"
	}}
)

func parseRoute4(r io.Reader) (string, error) { return parseRoute(r, route4) }

func parseRoute6(r io.Reader) (string, error) { return parseRoute(r, route6) }

func parseRoute(r io.Reader, t routeTable) (string, error) {
	name, best := "", uint64(0)
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		f := strings.Fields(scanner.Text())
		if len(f) < t.fields || !t.isDefault(f) {
			continue
		}
		flags, err := strconv.ParseUint(f[t.flags], 16, 32)
		if err != nil || flags&unix.RTF_UP == 0 {
			continue
		}
		metric, err := strconv.ParseUint(f[t.metric], t.metricBase, 32)
		if err != nil {
			continue
		}
		if name == "" || metric < best {
			name, best = f[t.iface], metric
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	if name == "" {
		return "", ErrNoDefaultRoute
	}
	return name, nil
}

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
