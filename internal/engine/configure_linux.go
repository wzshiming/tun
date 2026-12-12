package engine

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/netlink"
)

// The capture routes go to a table of their own, which rules send this host's own traffic and the traffic it forwards to; replies to the sockets bound to another interface, as bypass binds them, are never looked up there.
// A reverse path check of such a reply therefore finds the route back out of the interface it came in on, which keeps strict reverse path filtering (rp_filter=1) passing them.
const (
	// defaultTable holds the capture routes of every TUN Open configures without a Table.
	defaultTable = 0x74756e
	// defaultRulePriority is the priority of the rule that lets main's routes narrower than a default decide first, as they do for any destination they cover, without a RulePriority;
	// the rules that send to the capture table what main's default would otherwise route take the one after it.
	defaultRulePriority = 32761
)

// captureTable returns the table that holds the capture routes of cfg.
func (cfg Config) captureTable() int { return cmp.Or(cfg.Table, defaultTable) }

// suppressPriority returns the priority of the rule of cfg that lets main's narrower routes decide first.
func (cfg Config) suppressPriority() int { return cmp.Or(cfg.RulePriority, defaultRulePriority) }

// capturePriority returns the priority of the rules of cfg that send traffic to its capture table.
func (cfg Config) capturePriority() int { return cfg.suppressPriority() + 1 }

// defaultTools is empty: linux configures the TUN over netlink, with no command.
func defaultTools() tools { return tools{} }

// steps reads as ip(8) commands without the ip, which defaultRun carries out over netlink.
// The routes go into the capture table before the rules that send traffic there, so the table is whole when they apply.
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
	table := strconv.Itoa(cfg.captureTable())
	for _, p := range installRoutes(cfg) {
		add(!p.Addr().Is4(), "route", "add", p.String(), "dev", name, "table", table)
	}
	for _, r := range policyRules(cfg) {
		add(r.v6, slices.Concat([]string{r.argv[0], "rule", "add"}, r.argv[1:])...)
	}
	return ss, nil
}

// policyRule is a rule of policyRules, as ip(8) takes it after "rule add" with the family flag first.
type policyRule struct {
	v6 bool
	// shared tells a rule that every TUN of the family adds alike from one telling it apart by its address.
	shared bool
	argv   []string
}

// policyRules returns, for each family with an address, the rules that send what the TUN captures to its capture table:
// lookups no route of main's narrower than a default decides go there if they are a socket's without a source address yet,
// one's whose source is the TUN's address, or of a packet this host forwards; any other, that of a socket bound to another interface's address included, stays with main.
// An IPv6 rule from an address also takes a lookup without a source when the route found would give the socket that address, so it stands for the IPv4 rule from 0.0.0.0/32 too.
func policyRules(cfg Config) []policyRule {
	a4, a6 := addresses(cfg)
	table, suppress, capture := strconv.Itoa(cfg.captureTable()), strconv.Itoa(cfg.suppressPriority()), strconv.Itoa(cfg.capturePriority())
	var rules []policyRule
	for _, a := range []netip.Prefix{a4, a6} {
		if !a.IsValid() {
			continue
		}
		v6, family := a.Addr().Is6(), "-4"
		if v6 {
			family = "-6"
		}
		add := func(shared bool, argv ...string) {
			rules = append(rules, policyRule{v6: v6, shared: shared, argv: append([]string{family}, argv...)})
		}
		add(true, "pref", suppress, "table", "main", "suppress_prefixlength", "0")
		if !v6 {
			add(true, "pref", capture, "from", "0.0.0.0/32", "table", table)
		}
		add(false, "pref", capture, "from", netip.PrefixFrom(a.Addr(), a.Addr().BitLen()).String(), "table", table)
		add(true, "pref", capture, "not", "iif", "lo", "table", table)
	}
	return rules
}

// parseRule reads a rule of policyRules, from the family flag on, with the verb after "rule" left out.
func parseRule(argv []string) (netlink.Rule, error) {
	r := netlink.Rule{SuppressPrefixlen: -1}
	bad := fmt.Errorf("tun: unknown rule %q", argv)
	if len(argv) == 0 || (argv[0] != "-4" && argv[0] != "-6") {
		return r, bad
	}
	r.IPv6 = argv[0] == "-6"
	for rest := argv[1:]; len(rest) > 0; {
		if rest[0] == "not" {
			r.Invert, rest = true, rest[1:]
			continue
		}
		if len(rest) < 2 {
			return r, bad
		}
		key, value := rest[0], rest[1]
		rest = rest[2:]
		var err error
		switch key {
		case "pref":
			r.Priority, err = strconv.Atoi(value)
		case "from":
			r.Src, err = netip.ParsePrefix(value)
		case "iif":
			r.IIF = value
		case "table":
			if value == "main" {
				r.Table = unix.RT_TABLE_MAIN
			} else {
				r.Table, err = strconv.Atoi(value)
			}
		case "suppress_prefixlength":
			r.SuppressPrefixlen, err = strconv.Atoi(value)
		default:
			return r, bad
		}
		if err != nil {
			return r, fmt.Errorf("tun: rule %q: %w", argv, err)
		}
	}
	return r, nil
}

// defaultRun carries out a step of steps over netlink.
// A rule that is there already counts as added: one TUN's rules are another's, and a helper that could not remove its own leaves them for the next.
func defaultRun(_ context.Context, argv []string) error {
	if len(argv) > 3 && argv[1] == "rule" && argv[2] == "add" {
		r, err := parseRule(append([]string{argv[0]}, argv[3:]...))
		if err != nil {
			return err
		}
		if err := netlink.AddRule(r); err != nil && !errors.Is(err, unix.EEXIST) {
			return err
		}
		return nil
	}
	var op, arg, name string
	table := unix.RT_TABLE_MAIN
	switch {
	case len(argv) == 5 && argv[0] == "addr" && argv[1] == "add" && argv[3] == "dev":
		op, arg, name = "addr", argv[2], argv[4]
	case len(argv) == 7 && argv[0] == "route" && argv[1] == "add" && argv[3] == "dev" && argv[5] == "table":
		n, err := strconv.Atoi(argv[6])
		if err != nil {
			return fmt.Errorf("tun: step %q: %w", argv, err)
		}
		op, arg, name, table = "route", argv[2], argv[4], n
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
	if op == "addr" {
		return netlink.AddAddress(iface.Index, p)
	}
	return netlink.AddRoute(iface.Index, p, table)
}

// follow has nothing to follow on linux: no rule or route names an interface other than the TUN, so a change of network leaves them right.
func follow(tools, string, Config, runFunc) (stop func()) { return func() {} }

// unconfigure removes the rules of cfg, the configuration of the TUN of that interface index, that no other TUN uses:
// the one from its address unless another interface holds that address, and the shared ones of a family once its capture table holds no other interface's route of it.
// The TUN itself may still be there, about to go, and a rule that is not there is no failure.
func unconfigure(cfg Config, index int) error {
	held := map[netip.Addr]bool{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Index == index {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					held[p.Addr()] = true
				}
			}
		}
	}
	var errs []error
	rules := policyRules(cfg)
	inUse := map[bool]bool{}
	for _, rule := range rules {
		v6 := rule.v6
		if _, ok := inUse[v6]; ok {
			continue
		}
		used, err := netlink.TableHasRoutes(v6, cfg.captureTable(), index)
		if err != nil {
			// Unsure, the shared rules stay: inert once the table is empty, and needed while it is not.
			used = true
			errs = append(errs, err)
		}
		inUse[v6] = used
	}
	// Each rule names a source, an interface or a priority of its own, so its deletion takes no other.
	for _, rule := range rules {
		r, err := parseRule(rule.argv)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if rule.shared && inUse[rule.v6] || !rule.shared && held[r.Src.Addr()] {
			continue
		}
		// A kernel without the rule's family holds no rule of it.
		if err := netlink.DeleteRule(r); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EAFNOSUPPORT) {
			errs = append(errs, fmt.Errorf("tun: delete rule %q: %w", rule.argv, err))
		}
	}
	return errors.Join(errs...)
}
