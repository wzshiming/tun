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
	"strings"
	"testing"
	"time"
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
	for _, name := range []string{"-addr", "-mtu", "-bypass", "-include", "-name", "-dns"} {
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

func TestMainAcceptsTheBypassAndIncludeFlags(t *testing.T) {
	for _, args := range [][]string{
		{"-bypass=default", "-bypass=10.0.0.0/8,192.168.0.0/16"},
		{"-bypass="},
		{"-include="},
		{"-include=default,64:ff9b:2::/48"},
		{"-bypass=10.0.0.1,fd00::1"},
	} {
		if code, stderr := testRunMain(t, args...); code != testStopExitCode {
			t.Errorf("main %q exited %d with stderr %q, want the flags accepted", args, code, stderr)
		}
	}
	for _, flag := range []string{"-bypass", "-include"} {
		if code, _ := testRunMain(t, flag+"=10.0.0.0/33"); code == testStopExitCode {
			t.Errorf("main %s=10.0.0.0/33 parsed up to %s, want the invalid prefix rejected", flag, testStopFlag)
		}
	}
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

func TestMainHasTheTableAndRulePriorityFlagsOnLinuxAlone(t *testing.T) {
	for _, arg := range []string{"-table=100", "-rule-priority=1000"} {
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
