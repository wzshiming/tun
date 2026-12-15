package e2e

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/defaultroute/netlink"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/internal/privileged"
)

func TestE2EBypassBindsUDPToIPv4DefaultInterface(t *testing.T) {
	ttGate(t)
	iface, err := defaultroute.Interface("ip4")
	if errors.Is(err, defaultroute.ErrNoDefaultRoute) {
		t.Skip("no IPv4 default route on this host")
	}
	if err != nil {
		t.Fatalf("DefaultInterface(false) error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Connecting a UDP socket only records the peer; no packet leaves the host.
	conn, err := bypass.NewDialer(ttCaptureLabFunc).DialContext(ctx, "udp4", "198.18.0.1:9")
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("SO_BINDTODEVICE needs privilege on this kernel: %v", err)
	}
	if err != nil {
		t.Fatalf("DialContext(udp4, 198.18.0.1:9) error = %v", err)
	}
	defer conn.Close()
	if device := bypassFixBoundDevice(t, conn); device != iface.Name {
		t.Errorf("SO_BINDTODEVICE = %q, want %q (it holds the IPv4 default route)", device, iface.Name)
	}
}

func TestE2EBypassListenConfigBindsUDPToIPv4DefaultInterface(t *testing.T) {
	ttGate(t)
	iface, err := defaultroute.Interface("ip4")
	if errors.Is(err, defaultroute.ErrNoDefaultRoute) {
		t.Skip("no IPv4 default route on this host")
	}
	if err != nil {
		t.Fatalf("DefaultInterface(false) error = %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	conn, err := bypass.NewListenConfig(ttCaptureLabFunc).ListenPacket(ctx, "udp4", ":0")
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("SO_BINDTODEVICE needs privilege on this kernel: %v", err)
	}
	if err != nil {
		t.Fatalf("ListenPacket(udp4, :0) error = %v", err)
	}
	defer conn.Close()
	if device := bypassFixBoundDevice(t, conn); device != iface.Name {
		t.Errorf("SO_BINDTODEVICE = %q, want %q (it holds the IPv4 default route)", device, iface.Name)
	}
}

// bypassFixBoundDevice returns the interface name conn's socket is bound to by SO_BINDTODEVICE.
func bypassFixBoundDevice(t *testing.T, conn any) string {
	t.Helper()
	sc, ok := conn.(syscall.Conn)
	if !ok {
		t.Fatalf("%T is not a syscall.Conn", conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn error = %v", err)
	}
	var device string
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		device, optErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		t.Fatalf("RawConn.Control error = %v", err)
	}
	if optErr != nil {
		t.Fatalf("getsockopt(SO_BINDTODEVICE) error = %v", optErr)
	}
	return device
}

// TestE2ERootBypassFollowsPolicyRouting checks DefaultInterface in a new network namespace whose main table holds a default on main0 while a rule sends every lookup to a table whose default is on policy0, as wg-quick and Tailscale set up.
func TestE2ERootBypassFollowsPolicyRouting(t *testing.T) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root")
	}
	families := []struct {
		ipv6    bool
		network string
		family  byte
		def     string
	}{{false, "ip4", unix.AF_INET, "0.0.0.0/0"}}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		families = append(families, struct {
			ipv6    bool
			network string
			family  byte
			def     string
		}{true, "ip6", unix.AF_INET6, "::/0"})
	} else {
		t.Log("the kernel has no IPv6; checking IPv4 only")
	}
	err := netlink.InNewNetns(func() {
		index := map[string]int{}
		for _, pair := range [][2]string{{"main0", "main1"}, {"policy0", "policy1"}} {
			if err := netlink.AddVeth(pair[0], pair[1]); err != nil {
				t.Errorf("AddVeth(%s, %s): %v", pair[0], pair[1], err)
				return
			}
			for _, name := range pair {
				iface, err := net.InterfaceByName(name)
				if err == nil {
					err = netlink.SetUp(iface.Index)
				}
				if err != nil {
					t.Errorf("bringing %s up: %v", name, err)
					return
				}
				index[name] = iface.Index
			}
		}
		for _, f := range families {
			def := netip.MustParsePrefix(f.def)
			if err := netlink.AddRoute(index["main0"], def, unix.RT_TABLE_MAIN); err != nil {
				t.Errorf("AddRoute(%s, main0): %v", def, err)
				continue
			}
			if iface, err := defaultroute.Interface(f.network); err != nil || iface.Name != "main0" {
				t.Errorf("defaultroute.Interface(%s) with only the main table's default = %+v, %v; want main0", f.network, iface, err)
			}
			if err := netlink.AddRoute(index["policy0"], def, 51820); err != nil {
				t.Errorf("AddRoute(%s, policy0, table 51820): %v", def, err)
			}
			if err := netlink.AddRule(netlink.Rule{IPv6: f.ipv6, Table: 51820, Priority: 100, SuppressPrefixlen: -1}); err != nil {
				t.Errorf("AddRule(table 51820): %v", err)
			}
			if iface, err := defaultroute.Interface(f.network); err != nil || iface.Name != "policy0" {
				t.Errorf("defaultroute.Interface(%s) with a rule to table 51820 = %+v, %v; want policy0, which holds the default the kernel uses", f.network, iface, err)
			}
		}
	})
	if err != nil {
		t.Fatalf("unshare(CLONE_NEWNET) as root: %v", err)
	}
}
