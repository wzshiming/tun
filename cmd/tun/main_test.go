package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/tun"
)

// testRunMainEnv set to 1 makes the test binary run main instead of the tests.
const testRunMainEnv = "TUN_CMD_TEST_RUN_MAIN"

// testStopFlag ends every argument list testRunMain passes, so a child main that parses up to it exits there, never opening a device.
const (
	testStopFlag     = "-tun-cmd-test-stop"
	testStopExitCode = 3
)

func TestMain(m *testing.M) {
	if os.Getenv(testRunMainEnv) == "1" {
		flag.BoolFunc(testStopFlag[1:], "exits the test child before main gets past flag parsing", func(string) error {
			fmt.Fprintf(os.Stderr, "main parsed up to %s; every argument before it was accepted\n", testStopFlag)
			os.Exit(testStopExitCode)
			return nil
		})
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// testRunMainTimeout bounds a child of testRunMain, which exits within flag parsing.
const testRunMainTimeout = 30 * time.Second

// testRunMain runs main in a child process of the test binary with args, each one flag in -name or -name=value form, then testStopFlag, and returns its exit code and stderr.
func testRunMain(t *testing.T, args ...string) (int, string) {
	t.Helper()
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
			t.Fatalf("run main %q: %q is not one flag, so parsing could stop before %s", args, arg, testStopFlag)
		}
	}
	return testRunMainUnchecked(t, args...)
}

// testRunMainUnchecked is testRunMain for args that may end the flags before testStopFlag: the caller sees to it that main exits without opening a device.
func testRunMainUnchecked(t *testing.T, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testRunMainTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append(args, testStopFlag)...)
	cmd.Env = append(os.Environ(), testRunMainEnv+"=1")
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("run main %q: still running after %s, killed; stderr %q", args, testRunMainTimeout, stderr.String())
	}
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return ee.ExitCode(), stderr.String()
	}
	if err != nil {
		t.Fatalf("run main %q: %v", args, err)
	}
	return 0, stderr.String()
}

func TestMainRejectsAnInvalidDNSTargetLikeOtherFlags(t *testing.T) {
	wantCode, _ := testRunMain(t, "-mtu=x")
	if wantCode == testStopExitCode {
		t.Fatalf("main -mtu=x parsed up to %s, want -mtu x rejected", testStopFlag)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000"} {
		code, stderr := testRunMain(t, "-dns="+value)
		if want := `invalid value "` + value + `" for flag -dns`; code != wantCode || !strings.Contains(stderr, want) {
			t.Errorf("main -dns %q exited %d with stderr %q, want exit %d, as for -mtu x, with %q", value, code, stderr, wantCode, want)
		}
	}
}

func TestMainRejectsAnArgumentThatIsNoFlag(t *testing.T) {
	// The argument ends the flags, so main never reaches the flag that stops the child: it has to refuse the argument itself.
	// An MTU no device takes keeps a main that let the argument pass from opening one.
	code, stderr := testRunMainUnchecked(t, "-mtu=1", "up")
	if want := `unexpected argument "up"`; code != 2 || !strings.Contains(stderr, want) {
		t.Errorf("main -mtu=1 up exited %d with stderr %q, want exit 2 with %q", code, stderr, want)
	}
}

func TestMainHelpListsTheDNSFlag(t *testing.T) {
	code, stderr := testRunMain(t, "-h")
	if code != 0 {
		t.Errorf("main -h exited %d, want 0", code)
	}
	for _, name := range []string{"-addr", "-mtu", "-route", "-exclude", "-name", "-dns"} {
		if !strings.Contains(stderr, "\n  "+name+" ") {
			t.Errorf("main -h printed %q, want it to list %s", stderr, name)
		}
	}
}

func TestReadyAddrsAreNextToTheDeviceAddresses(t *testing.T) {
	for address, want := range map[string]string{
		"198.18.0.1/30":        "198.18.0.2",
		"198.18.0.2/30":        "198.18.0.1",
		"198.18.0.0/31":        "198.18.0.1",
		"198.18.0.1/31":        "198.18.0.0",
		"198.18.0.1/32":        "",
		"10.0.0.254/24":        "10.0.0.253",
		"fd00:6a77:7761::1/64": "fd00:6a77:7761::2",
		"fd00::1/127":          "fd00::",
		"fd00::1/128":          "",
	} {
		got := ""
		if addrs := readyAddrs([]netip.Prefix{netip.MustParsePrefix(address)}); len(addrs) > 0 {
			got = addrs[0].String()
		}
		if got != want {
			t.Errorf("readyAddrs(%s) = %q, want %q", address, got, want)
		}
	}
}

func TestMainAcceptsTheRouteAndExcludeFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-route=default"},
		{"-route=default,2001:db8::/32"},
		{"-route=10.0.0.0/8,2001:db8::/32", "-route=1.1.1.1"},
		{"-route="},
		{"-exclude=default", "-exclude=10.0.0.0/8,192.168.0.0/16"},
		{"-exclude="},
		{"-exclude=10.0.0.1,fd00::1"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, flag := range []string{"-route", "-exclude"} {
		if code, _ := testRunMain(t, flag+"=10.0.0.0/33"); code == testStopExitCode {
			t.Errorf("main %s=10.0.0.0/33 parsed up to %s, want the invalid prefix rejected", flag, testStopFlag)
		}
	}
	if code, _ := testRunMain(t, "-include=64:ff9b::/96"); code == testStopExitCode {
		t.Errorf("main -include parsed up to %s, want the flag unknown", testStopFlag)
	}
}

func TestMainHelpDescribesTheRouteAndExcludeDefaults(t *testing.T) {
	_, stderr := testRunMainUnchecked(t, "-h")
	for _, want := range []string{"(default each family of -addr)", "(default the blocks no route reaches"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("help lacks %q:\n%s", want, stderr)
		}
	}
}

func TestCaptureRoutes(t *testing.T) {
	both := ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")
	v4 := ttPrefixes("198.18.0.1/30")
	for _, tc := range []struct {
		name           string
		addresses      []netip.Prefix
		route, exclude []string
		want           []netip.Prefix
	}{
		{"the defaults are those of tun", both, nil, nil, tun.DefaultRoutes(both).Prefixes()},
		{"the defaults keep to the families of the addresses", v4, nil, nil, tun.DefaultRoutes(v4).Prefixes()},
		{"-route=default keeps to the families of the addresses", v4, []string{"default"}, nil, tun.DefaultRoutes(v4).Prefixes()},
		{"-route=default adds to the routes", v4, []string{"default,2001:db8::/32"}, []string{""}, ttPrefixes("0.0.0.0/0", "2001:db8::/32")},
		{"no -exclude leaves each family whole", both, nil, []string{""}, ttPrefixes("0.0.0.0/0", "::/0")},
		{"-route replaces the families", both, []string{"10.0.0.0/8,2001:db8::/32"}, nil, ttPrefixes("10.0.0.0/8", "2001:db8::/32")},
		{"an empty -route captures nothing", both, []string{""}, nil, nil},
		{"-exclude carves -route", v4, []string{"10.0.0.0/8"}, []string{"10.0.0.0/9"}, ttPrefixes("10.128.0.0/9")},
		{"-exclude=default captures NAT64", both, nil, []string{"default"}, tun.DefaultRoutes(both).Prefixes()},
		{"-exclude can take NAT64 too", both, nil, []string{"default,64:ff9b::/96,64:ff9b:1::/48"}, tun.DefaultRoutes(both).Difference(netset.PrefixesOf(ttPrefixes("64:ff9b::/96", "64:ff9b:1::/48")...)).Prefixes()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes, excluded := newRouteFlags()
			for _, v := range tc.route {
				if err := routes.Set(v); err != nil {
					t.Fatal(err)
				}
			}
			for _, v := range tc.exclude {
				if err := excluded.Set(v); err != nil {
					t.Fatal(err)
				}
			}
			if got := captureRoutes(tc.addresses, routes.Values(), excluded.Values()); !slices.Equal(got, tc.want) {
				t.Errorf("captureRoutes = %v, want %v", got, tc.want)
			}
		})
	}
}

func ttPrefixes(s ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(s))
	for i, p := range s {
		ps[i] = netip.MustParsePrefix(p)
	}
	return ps
}

func TestMainAcceptsTheQueueFlags(t *testing.T) {
	args := []string{"-session-queue-len=256", "-max-tcp-handshakes=4096", "-link-queue-len=2048"}
	if code, stderr := testRunMain(t, args...); code != testStopExitCode {
		t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
	}
	for _, arg := range []string{"-session-queue-len=x", "-max-tcp-handshakes=x", "-link-queue-len=x"} {
		if code, _ := testRunMain(t, arg); code == testStopExitCode {
			t.Errorf("main %s parsed up to %s, want the value rejected", arg, testStopFlag)
		}
	}
}

func TestMainHasTheLinuxFlagsOnLinuxAlone(t *testing.T) {
	for _, arg := range []string{"-table=100", "-rule-priority=1000", "-strict-routes"} {
		code, stderr := testRunMain(t, arg)
		if runtime.GOOS == "linux" && code != testStopExitCode {
			t.Errorf("main %s exited %d with stderr %q, want the flag accepted", arg, code, stderr)
		}
		if runtime.GOOS != "linux" && code == testStopExitCode {
			t.Errorf("main %s parsed up to %s on %s, want no such flag", arg, testStopFlag, runtime.GOOS)
		}
	}
}

func TestMainHasTheRingCapacityFlagOnWindowsAlone(t *testing.T) {
	code, stderr := testRunMain(t, "-ring-capacity=33554432")
	if runtime.GOOS == "windows" && code != testStopExitCode {
		t.Errorf("main -ring-capacity=33554432 exited %d with stderr %q, want the flag accepted", code, stderr)
	}
	if runtime.GOOS != "windows" && code == testStopExitCode {
		t.Errorf("main -ring-capacity=33554432 parsed up to %s on %s, want no such flag", testStopFlag, runtime.GOOS)
	}
}

func TestMainHasTheGUIDFlagOnWindowsAlone(t *testing.T) {
	code, stderr := testRunMain(t, "-guid={6BA7B810-9DAD-11D1-80B4-00C04FD430C8}")
	if runtime.GOOS == "windows" && code != testStopExitCode {
		t.Errorf("main -guid={6BA7B810-9DAD-11D1-80B4-00C04FD430C8} exited %d with stderr %q, want the flag accepted", code, stderr)
	}
	if runtime.GOOS != "windows" && code == testStopExitCode {
		t.Errorf("main -guid={6BA7B810-9DAD-11D1-80B4-00C04FD430C8} parsed up to %s on %s, want no such flag", testStopFlag, runtime.GOOS)
	}
}

func TestMainAcceptsTheStackFlag(t *testing.T) {
	for _, arg := range []string{"-stack=gvisor", "-stack=mixed", "-stack=system"} {
		if code, stderr := testRunMain(t, arg); code != testStopExitCode {
			t.Errorf("main %s exited %d with stderr %q, want the flag accepted", arg, code, stderr)
		}
	}
	code, stderr := testRunMain(t, "-stack=kernel")
	if want := `unknown stack "kernel"`; code == testStopExitCode || !strings.Contains(stderr, want) {
		t.Errorf("main -stack=kernel exited %d with stderr %q, want it rejected with %q", code, stderr, want)
	}
}

func TestMainAcceptsTheRuleAndSetFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-rule=pass->@reserved", "-rule=reject:quic", "-rule=tcp", "-rule=udp"},
		{"-set=office=10.1.0.0/16,192.0.2.7", "-rule=office=tcp->@office"},
		{"-rule=reject:tls->*.ads.example:443,ads.example:443", "-rule=pass:ssh", "-rule=tcp"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, arg := range []string{"-rule=tcp->", "-rule=drop:tcp", "-set=office", "-set=tcp=10.0.0.0/8", "-set=office=10.0.0.0/33"} {
		if code, _ := testRunMain(t, arg); code == testStopExitCode {
			t.Errorf("main %s parsed up to %s, want the value rejected", arg, testStopFlag)
		}
	}
}

func TestCheckRules(t *testing.T) {
	rules := func(texts ...string) []rule.Rule {
		var rs []rule.Rule
		for _, text := range texts {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatalf("rule.Parse(%q): %v", text, err)
			}
			rs = append(rs, r)
		}
		return rs
	}
	office := rule.Sets{"office": ttPrefixes("10.1.0.0/16")}
	for _, test := range []struct {
		name string
		opts tun.Options
		dns  bool
		want string
	}{
		{"no rules", tun.Options{}, true, ""},
		{"a set without rules", tun.Options{Sets: office}, false, "without any -rule"},
		{"rules", tun.Options{Rules: rules("pass->@reserved", "tcp")}, false, ""},
		{"never reached", tun.Options{Rules: rules("tcp", "tcp->443")}, false, "never reached"},
		{"a set named", tun.Options{Rules: rules("tcp<-@office"), Sets: office}, false, ""},
		{"a set not given", tun.Options{Rules: rules("tcp->@office")}, false, "office"},
		{"a set not named", tun.Options{Rules: rules("tcp"), Sets: office}, false, `no rule names the set "office"`},
		{"dns captured", tun.Options{Rules: rules("udp->53", "tcp")}, true, ""},
		{"dns not captured", tun.Options{Rules: rules("tcp")}, true, "-dns"},
	} {
		fs := flag.NewFlagSet("tun", flag.ContinueOnError)
		fs.String("dns", "", "")
		if test.dns {
			fs.Parse([]string{"-dns=1.1.1.1:53"})
		}
		err := checkRules(fs, test.opts)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: checkRules = %v, want an error of %q", test.name, err, test.want)
		}
	}
}

func TestCapturedAddrsKeepTheAddressesTheRulesCapture(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("fd00:6a77:7761::2")}
	if got := capturedAddrs(tun.Options{}, addrs, 80); !slices.Equal(got, addrs) {
		t.Errorf("capturedAddrs without rules = %v, want %v", got, addrs)
	}
	tcp6, err := rule.Parse("tcp->::/0")
	if err != nil {
		t.Fatal(err)
	}
	if got := capturedAddrs(tun.Options{Rules: []rule.Rule{tcp6}}, addrs, 80); !slices.Equal(got, addrs[1:]) {
		t.Errorf("capturedAddrs of tcp->::/0 = %v, want %v", got, addrs[1:])
	}
}

func TestFlagRoutes(t *testing.T) {
	addresses := ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")
	parse := func(texts ...string) []rule.Rule {
		var rs []rule.Rule
		for _, text := range texts {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatalf("rule.Parse(%q): %v", text, err)
			}
			rs = append(rs, r)
		}
		return rs
	}
	defaults := tun.DefaultRoutes(addresses)
	for _, test := range []struct {
		name  string
		opts  tun.Options
		flags []string
		want  netset.Prefixes
	}{
		{"no rules", tun.Options{}, nil, defaults},
		{"rules", tun.Options{Rules: parse("office=tcp->10.1.0.0/16", "udp->53")}, nil, defaults},
		{"rules of their destinations", tun.Options{Rules: parse("office=tcp->10.1.0.0/16,2001:db8::/32")}, nil, netset.PrefixesOf(ttPrefixes("10.1.0.0/16", "2001:db8::/32")...)},
		{"rules that let a block through", tun.Options{Rules: parse("pass->10.0.0.0/8", "tcp")}, nil, defaults.Difference(netset.PrefixesOf(ttPrefixes("10.0.0.0/8")...))},
		{"rules with -route", tun.Options{Rules: parse("office=tcp->10.1.0.0/16")}, []string{"-route=1.0.0.0/8"}, netset.PrefixesOf(ttPrefixes("1.0.0.0/8")...)},
		{"rules with -exclude", tun.Options{Rules: parse("office=tcp->10.1.0.0/16")}, []string{"-exclude=default"}, defaults},
	} {
		fs := flag.NewFlagSet("tun", flag.ContinueOnError)
		routes, excluded := newRouteFlags()
		fs.Var(routes, "route", "")
		fs.Var(excluded, "exclude", "")
		if err := fs.Parse(test.flags); err != nil {
			t.Fatal(err)
		}
		if got := netset.PrefixesOf(flagRoutes(addresses, test.opts, routes, excluded)...); !got.Equal(test.want) {
			t.Errorf("%s: flagRoutes = %v, want %v", test.name, got, test.want)
		}
	}
}

// TestExplain checks what -explain prints: the routes and the rules of the process, see tun.Explain.
func TestExplain(t *testing.T) {
	r, err := rule.Parse("reject:quic")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := explain(&out, tun.DefaultConfig(), tun.Options{Rules: []rule.Rule{r}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "routes:\n") || !strings.Contains(out.String(), "\nprocess:\n  reject:quic\n") {
		t.Errorf("explain printed:\n%s", out.String())
	}
}
