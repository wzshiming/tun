package engine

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
	"strings"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/routesock"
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
	for _, p := range installRoutes(cfg) {
		if p.Addr().Is4() {
			add(false, t.route, "-n", "add", "-inet", p.String(), "-interface", name)
		} else {
			add(true, t.route, "-n", "add", "-inet6", p.String(), "-interface", name)
		}
	}
	ss[lastV4].after = afterIPv4
	return ss, nil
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
// until the stop it returns: once each burst of routing socket messages settles, it ensures the scoped default for the default route then, unless the routing table holds it.
func follow(t tools, _ string, cfg Config, run runFunc) (stop func()) {
	if a4, _ := addresses(cfg); !a4.IsValid() || t.route == "" {
		return func() {}
	}
	m, err := routesock.Subscribe()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun: not following default route changes:", err)
		return func() {}
	}
	check := func(k *scopedKeeper) {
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
