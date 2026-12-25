package netconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wzshiming/netflow/defaultroute/routesock"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/peer"
)

func defaultTools() tools {
	return tools{ifconfig: "/sbin/ifconfig", route: "/sbin/route"}
}

func steps(t tools, name string, cfg Config) ([]step, error) {
	switch {
	case t.ifconfig == "":
		return nil, errors.New("tun: ifconfig command not found")
	case t.route == "":
		return nil, errors.New("tun: route command not found")
	}
	a4, a6 := addresses(cfg)
	var ss []step
	lastV4 := 0
	add := func(v6 bool, argv ...string) {
		if !v6 {
			lastV4 = len(ss)
		}
		ss = append(ss, step{argv: argv, v6: v6})
	}
	if a4.IsValid() {
		add(false, t.ifconfig, name, "inet", a4.String(), a4.Addr().String(), "alias")
	}
	if a6.IsValid() {
		add(true, t.ifconfig, name, "inet6", a6.String(), "alias")
	}
	add(false, t.ifconfig, name, "up")
	if subnet, ok := peerSubnet(a4); ok {
		add(false, routeArgv(t, name, cfg, true, subnet)...)
	}
	for _, p := range installRoutes(cfg) {
		add(p.Addr().Is6(), routeArgv(t, name, cfg, true, p)...)
	}
	// Without an IPv4 address no socket is bound for IPv4, so no scoped default is needed.
	if a4.IsValid() {
		ss[lastV4].after = afterIPv4
	}
	return ss, nil
}

// routeArgv returns the command that adds, or deletes, the capture route p.
func routeArgv(t tools, name string, _ Config, add bool, p netip.Prefix) []string {
	verb, family := "delete", "-inet"
	if add {
		verb = "add"
	}
	if p.Addr().Is6() {
		family = "-inet6"
	}
	return []string{t.route, "-n", verb, family, p.String(), "-interface", name}
}

// afterIPv4 runs once the last IPv4 step, the last IPv4 capture route, succeeded; a scoped default route that fails only warns.
func afterIPv4(ctx context.Context, t tools, run runFunc) (warning string) {
	if argv, err := scopedDefault(ctx, t.route, run); err != nil {
		return fmt.Sprintf("scoped default: %s: %v", strings.Join(argv, " "), err)
	}
	return ""
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// scopedDefault ensures a default route scoped to the default interface; without one, darwin finds no route for a socket bound there once a capture route covers its destination.
func scopedDefault(ctx context.Context, route string, run runFunc) (argv []string, err error) {
	def, ok := defaultGateway(ctx, route)
	if !ok {
		return nil, nil
	}
	return ensureScoped(ctx, route, run, def)
}

// defaultGateway returns the IPv4 default route, as route get reports it, unless there is none through a gateway on an interface of a plain name.
func defaultGateway(ctx context.Context, route string) (gatewayRoute, bool) {
	out, err := runOutput(ctx, []string{route, "-n", "get", "-inet", "default"})
	if err != nil {
		return gatewayRoute{}, false
	}
	var gateway, ifname string
	for line := range strings.Lines(string(out)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
		switch key {
		case "gateway":
			gateway = strings.TrimSpace(value)
		case "interface":
			ifname = strings.TrimSpace(value)
		}
	}
	gw, err := netip.ParseAddr(gateway)
	if err != nil || !gw.Is4() || !plainName.MatchString(ifname) {
		return gatewayRoute{}, false
	}
	return gatewayRoute{ifname: ifname, gateway: gw.String()}, true
}

// ensureScoped adds the default route through def's gateway scoped to its interface, or changes the one there to it.
func ensureScoped(ctx context.Context, route string, run runFunc, def gatewayRoute) (argv []string, err error) {
	argv = []string{route, "-n", "add", "-inet", "-ifscope", def.ifname, "default", def.gateway}
	if err = run(ctx, argv); err != nil && strings.Contains(err.Error(), "File exists") {
		argv = []string{route, "-n", "change", "-inet", "-ifscope", def.ifname, "default", def.gateway}
		err = run(ctx, argv)
	}
	return argv, err
}

// followSettle is how long a burst of route events must go quiet before the configuration is checked against the routes again.
var followSettle = 200 * time.Millisecond

// follow keeps the scoped default route configure added in step with the default route as the network changes, as when another Wi-Fi network or interface takes over,
// until the stop it returns: once each burst of routing socket messages settles, it ensures the scoped default for the default route then, unless the routing table holds it,
// while hasV4 reports that the TUN holds an IPv4 address.
func follow(t tools, _ string, hasV4 func() bool, run runFunc) (stop func()) {
	if t.route == "" {
		return func() {}
	}
	m, err := routesock.Subscribe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun: not following default route changes:", err)
		return func() {}
	}
	check := func(k *scopedKeeper) {
		if !hasV4() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		def, ok := defaultGateway(ctx, t.route)
		k.check(def, ok, hasScopedDefault, func(def gatewayRoute) {
			if argv, err := ensureScoped(ctx, t.route, run, def); err != nil {
				fmt.Fprintf(os.Stderr, "tun: scoped default: %s: %v\n", strings.Join(argv, " "), err)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// configure ensured the scoped default for the default route of now: the keeper starts from it, ensuring nothing.
		k := &scopedKeeper{}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if def, ok := defaultGateway(ctx, t.route); ok {
			k.ensured, k.seen = def, hasScopedDefault(def)
		}
		cancel()
		settled(m.Wait, followSettle, func() { check(k) })
	}()
	return func() {
		m.Close()
		<-done
	}
}

// hasScopedDefault reports whether the routing table holds an IPv4 default route through def's gateway scoped to its interface.
var hasScopedDefault = func(def gatewayRoute) bool {
	iface, err := net.InterfaceByName(def.ifname)
	if err != nil {
		return false
	}
	gw, err := netip.ParseAddr(def.gateway)
	if err != nil || !gw.Is4() {
		return false
	}
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return false
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return false
	}
	zero := func(a route.Addr) bool {
		ip, ok := a.(*route.Inet4Addr)
		return ok && ip.IP == [4]byte{}
	}
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Index != iface.Index || m.Flags&unix.RTF_IFSCOPE == 0 || m.Flags&unix.RTF_UP == 0 || len(m.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		if !zero(m.Addrs[unix.RTAX_DST]) || (m.Addrs[unix.RTAX_NETMASK] != nil && !zero(m.Addrs[unix.RTAX_NETMASK])) {
			continue
		}
		if g, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok && g.IP == gw.As4() {
			return true
		}
	}
	return false
}

// peerSubnet returns the subnet of a4, an IPv4 address of the utun, unless it holds no peer.
// A utun is point-to-point: macOS routes the destination of its address, which is the address itself so that the address reaches the TUN, and not its subnet,
// which configure routes into the TUN apart, for the peer the mixed and system stacks rewrite the system's TCP to and the rest of the subnet.
func peerSubnet(a4 netip.Prefix) (netip.Prefix, bool) {
	if !a4.IsValid() || !peer.Of(a4).IsValid() {
		return netip.Prefix{}, false
	}
	return a4.Masked(), true
}

// liveOpsOf returns the commands, carried out with run, that change the configuration of the TUN name opened as base.
func liveOpsOf(t tools, name string, _ int, base Config, run runFunc) Ops {
	return Ops{
		SetMTU: func(ctx context.Context, mtu int, _ Config) error {
			return run(ctx, []string{t.ifconfig, name, "mtu", strconv.Itoa(mtu)})
		},
		Address: func(ctx context.Context, add bool, p netip.Prefix, _ Config) error {
			subnet, routed := peerSubnet(p)
			switch {
			case add && p.Addr().Is4():
				if err := run(ctx, []string{t.ifconfig, name, "inet", p.String(), p.Addr().String(), "alias"}); err != nil || !routed {
					return err
				}
				return run(ctx, routeArgv(t, name, base, true, subnet))
			case add:
				return run(ctx, []string{t.ifconfig, name, "inet6", p.String(), "alias"})
			case p.Addr().Is4():
				if routed {
					// The route may be gone with an earlier failure; the address goes all the same.
					run(ctx, routeArgv(t, name, base, false, subnet))
				}
				return run(ctx, []string{t.ifconfig, name, "inet", p.Addr().String(), "-alias"})
			}
			return run(ctx, []string{t.ifconfig, name, "inet6", p.Addr().String(), "-alias"})
		},
		Route: func(ctx context.Context, add bool, p netip.Prefix) error {
			return run(ctx, routeArgv(t, name, base, add, p))
		},
		// The first IPv4 address needs the scoped default that configure ensures after the IPv4 steps.
		After: func(ctx context.Context, from, to Config) string {
			if f4, _ := addresses(from); f4.IsValid() {
				return ""
			}
			if t4, _ := addresses(to); !t4.IsValid() {
				return ""
			}
			return afterIPv4(ctx, t, run)
		},
	}
}

// unconfigure has nothing to undo on darwin: the routes go with the TUN, and the scoped default stays for the interface it serves.
func unconfigure(Config, int) error { return nil }

// defaultRun runs argv without a shell; a failure's error carries the command's combined output.
func defaultRun(ctx context.Context, argv []string) error {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if out = bytes.TrimSpace(out); err != nil && len(out) > 0 {
		err = fmt.Errorf("%w: %s", err, out)
	}
	return err
}
