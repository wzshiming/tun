package netconf

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/netflow/defaultroute/netlink"
	"golang.org/x/sys/unix"
)

const ttIfName = "tun0"

// ttWithoutTool is empty: linux needs no command.
var ttWithoutTool []struct {
	have    tools
	missing string
}

// ttCommandTable adds linux's steps for a4, a6 and the IPv4 and IPv6 capture routes v4 and v6:
// the routes go to table 7632238, then the rules that send there what main's default would route.
func ttCommandTable(a4, a6 netip.Prefix, v4, v6 []netip.Prefix, add func(isV6 bool, argv ...string)) {
	if a4.IsValid() {
		add(false, "addr", "add", ttWithLen(a4), "dev", ttIfName)
	}
	if a6.IsValid() {
		add(true, "addr", "add", ttWithLen(a6), "dev", ttIfName)
	}
	add(false, "link", "set", "dev", ttIfName, "up")
	for _, p := range v4 {
		add(false, "route", "add", p.String(), "dev", ttIfName, "table", "7632238")
	}
	for _, p := range v6 {
		add(true, "route", "add", p.String(), "dev", ttIfName, "table", "7632238")
	}
	if a4.IsValid() {
		add(false, "-4", "rule", "add", "pref", "32761", "table", "main", "suppress_prefixlength", "0")
		add(false, "-4", "rule", "add", "pref", "32762", "iif", "lo", "table", "7632238")
		add(false, "-4", "rule", "add", "pref", "32762", "from", a4.Addr().String()+"/32", "table", "7632238")
		add(false, "-4", "rule", "add", "pref", "32762", "not", "iif", "lo", "table", "7632238")
	}
	if a6.IsValid() {
		add(true, "-6", "rule", "add", "pref", "32761", "table", "main", "suppress_prefixlength", "0")
		add(true, "-6", "rule", "add", "pref", "32762", "iif", "lo", "table", "7632238")
		add(true, "-6", "rule", "add", "pref", "32762", "from", a6.Addr().String()+"/128", "table", "7632238")
		add(true, "-6", "rule", "add", "pref", "32762", "not", "iif", "lo", "table", "7632238")
	}
}

func TestConfigureNeverAsksForDefaultRouteOnLinux(t *testing.T) {
	ttGuardSystem(t)
	cfg := ttDefaultConfig()
	rec := &ttRecorder{}
	out := &ttOutputRecorder{out: ttRouteGetDefault}
	runCommand, runOutput = rec.run, out.output
	warnings, err := configure(t.Context(), ttTools, ttIfName, cfg, rec.run)
	if err != nil || len(warnings) != 0 {
		t.Errorf("configure = %q, %v; want no warnings and no error", warnings, err)
	}
	if calls := out.recorded(); len(calls) != 0 {
		t.Errorf("configure on linux called runOutput with\n%s\nwant no call: only darwin scopes a default route", ttLines(calls))
	}
	ttCheckArgvs(t, rec.recorded(), ttArgvs(ttWantSteps(t, cfg)))
}

func TestStepsOnLinuxNeedNoTool(t *testing.T) {
	if _, err := steps(tools{}, ttIfName, ttDefaultConfig()); err != nil {
		t.Errorf("steps without any tool = %v, want nil: linux configures over netlink", err)
	}
}

func TestDefaultRunRejectsUnknownSteps(t *testing.T) {
	for _, argv := range [][]string{
		nil,
		{"addr", "del", "198.18.0.1/30", "dev", ttIfName},
		{"link", "set", "dev", ttIfName, "down"},
		{"rule", "add", "198.18.0.1/30", "dev", ttIfName},
		{"/sbin/ip", "-4", "addr", "add", "198.18.0.1/30", "dev", ttIfName},
	} {
		if err := defaultRun(t.Context(), argv); err == nil {
			t.Errorf("defaultRun(%q) = nil, want an error", argv)
		}
	}
}

// TestConfigureOverNetlinkInNetns configures veth tt0, standing in for the TUN, in a new network namespace with no ip command run.
func TestConfigureOverNetlinkInNetns(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Addresses = ttPrefixes("198.18.0.1/30")
	cfg.Routes = ttRoutes(cfg.Addresses)
	err := netlink.InNewNetns(func() {
		if err := netlink.AddVeth("tt0", "tt1"); err != nil {
			t.Errorf("AddVeth: %v", err)
			return
		}
		warnings, err := configure(t.Context(), tools{}, "tt0", cfg, defaultRun)
		if err != nil || len(warnings) != 0 {
			t.Errorf("configure = %q, %v; want no warnings and no error", warnings, err)
			return
		}
		iface, err := net.InterfaceByName("tt0")
		if err != nil {
			t.Errorf("InterfaceByName(tt0): %v", err)
			return
		}
		if iface.Flags&net.FlagUp == 0 {
			t.Errorf("tt0 flags = %v, want up", iface.Flags)
		}
		addrs, _ := iface.Addrs()
		if !slices.ContainsFunc(addrs, func(a net.Addr) bool { return a.String() == "198.18.0.1/30" }) {
			t.Errorf("tt0 holds %v, want 198.18.0.1/30", addrs)
		}
		for _, p := range installRoutes(cfg) {
			// The last address of the prefix: its first may be 0.0.0.0, which the kernel never routes.
			last := ttLastAddr(p)
			if !last.IsGlobalUnicast() {
				continue
			}
			r, err := netlink.RouteGet(last)
			if err != nil || r.Index != iface.Index || r.Bits != p.Bits() {
				t.Errorf("RouteGet(%s) = %+v, %v; want the %s capture route out of tt0", last, r, err, p)
			}
		}
		// A second run finds the address there already, and fails as ip(8) did.
		if _, err := configure(t.Context(), tools{}, "tt0", cfg, defaultRun); !errors.Is(err, unix.EEXIST) {
			t.Errorf("configure again = %v, want EEXIST", err)
		}
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

func ttLastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func TestParseRuleReadsEveryPolicyRule(t *testing.T) {
	cfg := ttDefaultConfig()
	want := []netlink.Rule{
		{Priority: 32761, Table: unix.RT_TABLE_MAIN, SuppressPrefixlen: 0},
		{Priority: 32762, IIF: "lo", Table: defaultTable, SuppressPrefixlen: -1},
		{Priority: 32762, Src: netip.MustParsePrefix("198.18.0.1/32"), Table: defaultTable, SuppressPrefixlen: -1},
		{Priority: 32762, IIF: "lo", Invert: true, Table: defaultTable, SuppressPrefixlen: -1},
		{IPv6: true, Priority: 32761, Table: unix.RT_TABLE_MAIN, SuppressPrefixlen: 0},
		{IPv6: true, Priority: 32762, IIF: "lo", Table: defaultTable, SuppressPrefixlen: -1},
		{IPv6: true, Priority: 32762, Src: netip.MustParsePrefix("fd00:6a77:7761::1/128"), Table: defaultTable, SuppressPrefixlen: -1},
		{IPv6: true, Priority: 32762, IIF: "lo", Invert: true, Table: defaultTable, SuppressPrefixlen: -1},
	}
	rules := policyRules(cfg)
	if len(rules) != len(want) {
		t.Fatalf("policyRules = %d rules, want %d", len(rules), len(want))
	}
	for i, rule := range rules {
		r, err := parseRule(rule.argv)
		// Only the rule from the TUN's own address is its alone.
		own := want[i].Src.IsValid()
		if err != nil || r != want[i] || rule.v6 != want[i].IPv6 || rule.shared == own {
			t.Errorf("parseRule(%q) = %+v, %v (shared %v); want %+v", rule.argv, r, err, rule.shared, want[i])
		}
	}
	for _, argv := range [][]string{
		nil,
		{"rule", "add"},
		{"-4", "pref"},
		{"-4", "pref", "x"},
		{"-4", "dev", ttIfName},
		{"-6", "from", "fd00::1", "table", "main", "fwmark"},
	} {
		if _, err := parseRule(argv); err == nil {
			t.Errorf("parseRule(%q) = nil error, want one", argv)
		}
	}
}

// TestUnconfigureKeepsRulesAnotherTUNUses configures veths tt0 and ta0, standing in for two TUNs, in a new network namespace,
// and unconfigures one at a time: the shared rules stay while the other's routes are in the capture table, and go with the last.
func TestUnconfigureKeepsRulesAnotherTUNUses(t *testing.T) {
	cfgA := Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Routes: ttPrefixes("128.0.0.0/1")}
	cfgB := Config{Addresses: ttPrefixes("198.18.0.5/30"), MTU: 1500, Routes: ttPrefixes("0.0.0.0/1")}
	check := func(when string, cfg Config, wantShared, wantOwn bool) {
		t.Helper()
		ttCheckRules(t, when, cfg, wantShared, wantOwn)
	}
	err := netlink.InNewNetns(func() {
		index := map[string]int{}
		for name, cfg := range map[string]Config{"tt0": cfgA, "ta0": cfgB} {
			if err := netlink.AddVeth(name, name[:2]+"1"); err != nil {
				t.Errorf("AddVeth(%s): %v", name, err)
				return
			}
			if _, err := configure(t.Context(), tools{}, name, cfg, defaultRun); err != nil {
				t.Errorf("configure(%s) = %v", name, err)
				return
			}
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Errorf("InterfaceByName(%s): %v", name, err)
				return
			}
			index[name] = iface.Index
		}
		check("configured", cfgA, true, true)
		check("configured", cfgB, true, true)

		// tt0 still up, as a TUN about to close is: its own routes do not keep the shared rules.
		if err := unconfigure(cfgA, index["tt0"]); err != nil {
			t.Errorf("unconfigure(tt0) = %v", err)
		}
		check("tt0 unconfigured", cfgA, true, false)
		check("tt0 unconfigured", cfgB, true, true)
		if err := unconfigure(cfgA, index["tt0"]); err != nil {
			t.Errorf("unconfigure(tt0) again = %v, want nil: a rule that is gone is no failure", err)
		}

		for _, name := range []string{"tt0", "ta0"} {
			if err := netlink.DeleteLink(name); err != nil {
				t.Errorf("DeleteLink(%s): %v", name, err)
			}
		}
		if err := unconfigure(cfgB, index["ta0"]); err != nil {
			t.Errorf("unconfigure(ta0) = %v", err)
		}
		check("both unconfigured", cfgB, false, false)
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

// ttCheckRules checks which rules of policyRules(cfg) are there: the shared ones if wantShared, the TUN's own if wantOwn.
func ttCheckRules(t *testing.T, when string, cfg Config, wantShared, wantOwn bool) {
	t.Helper()
	for _, rule := range policyRules(cfg) {
		r, err := parseRule(rule.argv)
		if err != nil {
			t.Fatalf("parseRule(%q): %v", rule.argv, err)
		}
		if want := rule.shared && wantShared || !rule.shared && wantOwn; ttRulePresent(t, r) != want {
			t.Errorf("%s: rule %q present = %v, want %v", when, rule.argv, !want, want)
		}
	}
}

// ttRulePresent reports whether r is there, by adding it: the kernel refuses a rule it holds already.
func ttRulePresent(t *testing.T, r netlink.Rule) bool {
	t.Helper()
	switch err := netlink.AddRule(r); {
	case err == nil:
		if err := netlink.DeleteRule(r); err != nil {
			t.Errorf("DeleteRule(%+v): %v", r, err)
		}
		return false
	case errors.Is(err, unix.EEXIST):
		return true
	default:
		t.Errorf("AddRule(%+v): %v", r, err)
		return false
	}
}

func TestPolicyRulesTakeTheTableAndRulePriorityOfTheConfig(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Addresses = ttPrefixes("198.18.0.1/30")
	cfg.Routes = ttRoutes(cfg.Addresses)
	cfg.Linux.Table, cfg.Linux.RulePriority = 100, 1000
	want := []netlink.Rule{
		{Priority: 1000, Table: unix.RT_TABLE_MAIN, SuppressPrefixlen: 0},
		{Priority: 1001, IIF: "lo", Table: 100, SuppressPrefixlen: -1},
		{Priority: 1001, Src: netip.MustParsePrefix("198.18.0.1/32"), Table: 100, SuppressPrefixlen: -1},
		{Priority: 1001, IIF: "lo", Invert: true, Table: 100, SuppressPrefixlen: -1},
	}
	rules := policyRules(cfg)
	if len(rules) != len(want) {
		t.Fatalf("policyRules = %d rules, want %d", len(rules), len(want))
	}
	for i, rule := range rules {
		if r, err := parseRule(rule.argv); err != nil || r != want[i] {
			t.Errorf("parseRule(%q) = %+v, %v; want %+v", rule.argv, r, err, want[i])
		}
	}
	ss, err := steps(tools{}, ttIfName, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.argv[0] == "route" && s.argv[len(s.argv)-1] != "100" {
			t.Errorf("step %q, want the route in table 100", s.argv)
		}
	}
}

func TestPolicyRulesOfStrictRoutesLeaveOutTheSuppressRule(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Linux.StrictRoutes = true
	for _, rule := range policyRules(cfg) {
		r, err := parseRule(rule.argv)
		if err != nil {
			t.Fatalf("parseRule(%q): %v", rule.argv, err)
		}
		if r.SuppressPrefixlen >= 0 || r.Table == unix.RT_TABLE_MAIN {
			t.Errorf("policyRules with StrictRoutes holds %q, want no rule of main", rule.argv)
		}
	}
	if got, want := len(policyRules(cfg)), len(policyRules(ttDefaultConfig()))-2; got != want {
		t.Errorf("policyRules with StrictRoutes = %d rules, want %d: those without it less the suppress rule of each family", got, want)
	}
}

// TestStrictRoutesTakeWhatANarrowerRouteOfMainWould configures veth tt0, standing in for the TUN, with the route 10.0.0.0/8 in a new network namespace that has a LAN, 10.1.0.0/16 on lan0:
// without StrictRoutes the LAN keeps 10.1.2.3, with it the TUN takes it, and either way the TUN takes 10.2.3.4; unconfigure leaves no rule.
func TestStrictRoutesTakeWhatANarrowerRouteOfMainWould(t *testing.T) {
	for _, strict := range []bool{false, true} {
		cfg := Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Routes: ttPrefixes("10.0.0.0/8")}
		cfg.Linux.StrictRoutes = strict
		err := netlink.InNewNetns(func() {
			for _, veth := range [][2]string{{"tt0", "tt1"}, {"lan0", "lan1"}} {
				if err := netlink.AddVeth(veth[0], veth[1]); err != nil {
					t.Errorf("AddVeth(%s): %v", veth[0], err)
					return
				}
			}
			lan, err := net.InterfaceByName("lan0")
			if err != nil {
				t.Error(err)
				return
			}
			if err := netlink.AddAddress(lan.Index, netip.MustParsePrefix("10.1.0.1/16")); err != nil {
				t.Errorf("AddAddress(lan0): %v", err)
				return
			}
			for _, name := range []string{"lan0", "lan1", "tt1"} {
				iface, err := net.InterfaceByName(name)
				if err == nil {
					err = netlink.SetUp(iface.Index)
				}
				if err != nil {
					t.Errorf("SetUp(%s): %v", name, err)
					return
				}
			}
			if _, err := configure(t.Context(), tools{}, "tt0", cfg, defaultRun); err != nil {
				t.Errorf("configure = %v", err)
				return
			}
			tt, err := net.InterfaceByName("tt0")
			if err != nil {
				t.Error(err)
				return
			}
			wantLAN := lan.Index
			if strict {
				wantLAN = tt.Index
			}
			for dst, want := range map[string]int{"10.1.2.3": wantLAN, "10.2.3.4": tt.Index} {
				r, err := netlink.RouteGet(netip.MustParseAddr(dst))
				if err != nil || r.Index != want {
					t.Errorf("StrictRoutes %t: route to %s leaves through index %d (%v), want %d (tt0 %d, lan0 %d)", strict, dst, r.Index, err, want, tt.Index, lan.Index)
				}
			}
			if err := unconfigure(cfg, tt.Index); err != nil {
				t.Errorf("unconfigure = %v", err)
			}
			for _, r := range []netlink.Rule{
				{Priority: 32761, Table: unix.RT_TABLE_MAIN, SuppressPrefixlen: 0},
				{Priority: 32762, IIF: "lo", Table: defaultTable, SuppressPrefixlen: -1},
			} {
				if ttRulePresent(t, r) {
					t.Errorf("StrictRoutes %t: rule %+v left after unconfigure", strict, r)
				}
			}
		})
		if err != nil {
			t.Skipf("unshare(CLONE_NEWNET): %v", err)
		}
	}
}
