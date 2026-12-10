package tun

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/netlink"
)

// defaultTools is empty: linux configures the TUN over netlink, with no command.
func defaultTools() tools { return tools{} }

// steps reads as ip(8) commands without the ip, which defaultRun carries out over netlink.
func steps(_ tools, name string, cfg Config) ([]step, error) {
	a4, a6 := addresses(cfg)
	var ss []step
	add := func(v6 bool, argv ...string) { ss = append(ss, step{argv: argv, v6: v6}) }
	if a4.IsValid() {
		add(false, "addr", "add", a4.String(), "dev", name)
	}
	if a6.IsValid() {
		add(true, "addr", "add", a6.String(), "dev", name)
	}
	add(false, "link", "set", "dev", name, "up")
	for _, p := range installRoutes(cfg) {
		add(!p.Addr().Is4(), "route", "add", p.String(), "dev", name)
	}
	return ss, nil
}

// defaultRun carries out a step of steps over netlink.
func defaultRun(_ context.Context, argv []string) error {
	var op, arg, name string
	switch {
	case len(argv) == 5 && argv[1] == "add" && argv[3] == "dev":
		op, arg, name = argv[0], argv[2], argv[4]
	case len(argv) == 5 && argv[0] == "link" && argv[1] == "set" && argv[2] == "dev" && argv[4] == "up":
		op, name = "up", argv[3]
	default:
		return fmt.Errorf("tun: unknown step %q", argv)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if op == "up" {
		return netlink.SetUp(iface.Index)
	}
	p, err := netip.ParsePrefix(arg)
	if err != nil {
		return err
	}
	switch op {
	case "addr":
		return netlink.AddAddress(iface.Index, p)
	case "route":
		return netlink.AddRoute(iface.Index, p, unix.RT_TABLE_MAIN)
	}
	return fmt.Errorf("tun: unknown step %q", argv)
}
