//go:build linux

package bypass

import (
	"bufio"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// DefaultInterface returns the interface holding the family's default route, or ErrNoDefaultRoute when there is none.
func DefaultInterface(ipv6 bool) (*net.Interface, error) {
	path, parse := "/proc/net/route", parseRoute4
	if ipv6 {
		path, parse = "/proc/net/ipv6_route", parseRoute6
	}
	f, err := os.Open(path)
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
