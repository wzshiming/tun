package e2e

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/netlink"
	"github.com/wzshiming/tun/internal/stack"
	"github.com/wzshiming/tun/internal/unrouted"
)

// rpFilterChildEnv marks the copy of the test binary that TestE2ERootStrictRPFilter runs in a new network namespace.
const rpFilterChildEnv = "TUN_E2E_RPFILTER_CHILD"

// TestE2ERootStrictRPFilter opens a TUN on a host whose interfaces check reverse paths strictly (rp_filter=1), as some distributions set them,
// and checks that what a TUN must leave working still does: the bypass dialer reaching a server past the default route,
// a socket bound to the physical interface's address, and a connection from outside to that address.
// Each is a reply coming in on the physical interface that a check finding the TUN's capture routes the way back would drop.
// The host is a copy of the binary in a new network namespace; the outside is another namespace across a veth pair.
func TestE2ERootStrictRPFilter(t *testing.T) {
	if os.Getenv(rpFilterChildEnv) == "1" {
		rpFilterChild(t)
		return
	}
	ttGate(t)
	if !hook.IsElevated() {
		t.Skip("needs root")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestE2ERootStrictRPFilter$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), rpFilterChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	t.Logf("child:\n%s", out)
	if err != nil {
		t.Fatalf("child in a new network namespace: %v", err)
	}
}

// The outside answers on 1.1.1.1, an address the TUN captures, past this host's default route out of phys0 at 192.0.2.2.
var (
	rpServer  = netip.MustParseAddrPort("1.1.1.1:8080")
	rpPhys    = netip.MustParsePrefix("192.0.2.2/24")
	rpInbound = netip.AddrPortFrom(rpPhys.Addr(), 9090)
)

func rpFilterChild(t *testing.T) {
	outside := rpOutside(t)
	if err := netlink.AddVethPeerIn("phys0", "phys1", outside.netns); err != nil {
		t.Fatalf("AddVethPeerIn(phys0, phys1): %v", err)
	}
	for name, addr := range map[string]netip.Prefix{"lo": {}, "phys0": rpPhys} {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatalf("InterfaceByName(%s): %v", name, err)
		}
		if addr.IsValid() {
			if err := netlink.AddAddress(iface.Index, addr); err != nil {
				t.Fatalf("AddAddress(%s, %s): %v", name, addr, err)
			}
		}
		if err := netlink.SetUp(iface.Index); err != nil {
			t.Fatalf("SetUp(%s): %v", name, err)
		}
		if name == "phys0" {
			if err := netlink.AddRoute(iface.Index, netip.MustParsePrefix("0.0.0.0/0"), unix.RT_TABLE_MAIN); err != nil {
				t.Fatalf("AddRoute(default, phys0): %v", err)
			}
		}
	}
	outside.do(t, rpOutsideServe)
	// The interfaces made after this, the TUN among them, take default's value.
	for _, conf := range []string{"all", "default", "phys0"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+conf+"/rp_filter", []byte("1"), 0o644); err != nil {
			t.Fatalf("rp_filter of %s: %v", conf, err)
		}
	}

	cfg := tun.Config{Addresses: ttPrefixes("198.18.0.1/30"), MTU: 1500, Bypass: unrouted.Prefixes(), Include: unrouted.NAT64()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dev := ttOpen(t, ctx, cfg)
	if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + dev.Interface + "/rp_filter"); err != nil || string(b) != "1\n" {
		t.Fatalf("rp_filter of %s = %q, %v; want 1", dev.Interface, b, err)
	}
	if got := ttRouteDev(t, rpServer.Addr().String()); got != dev.Interface {
		t.Fatalf("route to %s leaves through %q, want %s", rpServer.Addr(), got, dev.Interface)
	}
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: bypass.NewDialer(tun.CaptureRoutes(cfg)).DialContext})
	errCh := make(chan error, 1)
	go func() { errCh <- stack.Serve(ctx, dev, mux, stack.Options{}) }()

	// The stack dials the server out of phys0 for the connection the TUN captured, and the server's reply comes back in there.
	if got, err := rpRead(ctx, &net.Dialer{}, rpServer); err != nil || got != "out" {
		t.Errorf("dial %s through %s = %q, %v; want \"out\" from the server, relayed by a bypass dial", rpServer, dev.Interface, got, err)
	}
	bound := &net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(rpPhys.Addr(), 0))}
	if got, err := rpRead(ctx, bound, rpServer); err != nil || got != "out" {
		t.Errorf("dial %s from %s = %q, %v; want \"out\" from the server", rpServer, rpPhys.Addr(), got, err)
	}
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(rpInbound))
	if err != nil {
		t.Fatalf("Listen(%s): %v", rpInbound, err)
	}
	defer ln.Close()
	go rpAnswer(ln, "in")
	var got string
	outside.do(t, func() error {
		got, err = rpRead(ctx, &net.Dialer{}, rpInbound)
		return nil
	})
	if err != nil || got != "in" {
		t.Errorf("dial %s from outside = %q, %v; want \"in\"", rpInbound, got, err)
	}
	ttTeardown(t, cancel, errCh, dev)
}

// rpNetns is a thread in a network namespace of its own, which runs what do gives it.
type rpNetns struct {
	netns int
	work  chan func() error
	done  chan error
}

// rpOutside starts the outside: phys1, moved in from this namespace later, will hold 1.1.1.1/24 and route the host's 192.0.2.0/24.
func rpOutside(t *testing.T) *rpNetns {
	n := &rpNetns{work: make(chan func() error), done: make(chan error)}
	ready := make(chan error, 1)
	go func() {
		// The thread never returns to the test's namespace: it ends with the goroutine, still locked.
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ready <- err
			return
		}
		fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		n.netns = fd
		ready <- err
		for fn := range n.work {
			n.done <- fn()
		}
	}()
	if err := <-ready; err != nil {
		t.Fatalf("outside namespace: %v", err)
	}
	t.Cleanup(func() {
		close(n.work)
		unix.Close(n.netns)
	})
	return n
}

func (n *rpNetns) do(t *testing.T, fn func() error) {
	t.Helper()
	n.work <- fn
	if err := <-n.done; err != nil {
		t.Fatalf("outside: %v", err)
	}
}

// rpOutsideServe, run in the outside namespace, brings phys1 up and serves "out" at rpServer.
func rpOutsideServe() error {
	for name, addr := range map[string]netip.Prefix{"lo": {}, "phys1": netip.PrefixFrom(rpServer.Addr(), 24)} {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		if addr.IsValid() {
			if err := netlink.AddAddress(iface.Index, addr); err != nil {
				return err
			}
		}
		if err := netlink.SetUp(iface.Index); err != nil {
			return err
		}
		if name == "phys1" {
			if err := netlink.AddRoute(iface.Index, rpPhys.Masked(), unix.RT_TABLE_MAIN); err != nil {
				return err
			}
		}
	}
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(rpServer))
	if err != nil {
		return err
	}
	go rpAnswer(ln, "out")
	return nil
}

// rpAnswer writes reply to each connection ln accepts, and closes it, until ln closes.
func rpAnswer(ln *net.TCPListener, reply string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Write([]byte(reply))
		c.Close()
	}
}

// rpRead reads what the server at addr writes to a connection d dials, within a few seconds.
func rpRead(ctx context.Context, d *net.Dialer, addr netip.AddrPort) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return "", err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	b, err := io.ReadAll(c)
	return string(b), err
}
