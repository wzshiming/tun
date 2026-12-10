package tun

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/tun/internal/netlink"
)

const ttIfName = "tun0"

// ttWithoutTool is empty: linux needs no command.
var ttWithoutTool []struct {
	have    tools
	missing string
}

// ttCommandTable adds linux's steps for a4, a6 and the IPv4 and IPv6 capture routes v4 and v6.
func ttCommandTable(a4, a6 netip.Prefix, v4, v6 []netip.Prefix, add func(isV6 bool, argv ...string)) {
	if a4.IsValid() {
		add(false, "addr", "add", ttWithLen(a4), "dev", ttIfName)
	}
	if a6.IsValid() {
		add(true, "addr", "add", ttWithLen(a6), "dev", ttIfName)
	}
	add(false, "link", "set", "dev", ttIfName, "up")
	for _, p := range v4 {
		add(false, "route", "add", p.String(), "dev", ttIfName)
	}
	for _, p := range v6 {
		add(true, "route", "add", p.String(), "dev", ttIfName)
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
