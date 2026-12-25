package e2e

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/icmp"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/internal/privileged"
)

// TestE2ERootMixed serves a TUN with StackMixed: its TCP with that of the system, its UDP with gVisor.
func TestE2ERootMixed(t *testing.T) { ttSystemTCP(t, tun.StackMixed) }

// TestE2ERootSystem serves a TUN with StackSystem: its TCP with that of the system, its UDP directly.
func TestE2ERootSystem(t *testing.T) { ttSystemTCP(t, tun.StackSystem) }

// ttSystemTCP serves a TUN with st, a stack that hands TCP to the system, which takes the addresses from the device.
func ttSystemTCP(t *testing.T, st tun.Stack) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root or an elevated process")
	}
	// Routing these alone keeps the runner's own traffic off the TUN.
	captured := ttPrefixes("1.1.1.1/32", "2606:4700:4700::1111/128", netip.PrefixFrom(ttUDPEchoTarget.Addr(), 32).String(), netip.PrefixFrom(ttUDP6EchoTarget.Addr(), 128).String())
	cfg := ttConfig(nil)
	cfg.Routes = captured
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dev := ttOpen(t, ctx, cfg)
	// IPv6 may be missing on the runner, which only warns.
	v6 := len(dev.Warnings) == 0
	if !v6 {
		t.Logf("Open warned, IPv6 left out: %q", dev.Warnings)
	}
	ttWaitFor(t, 10*time.Second, func() bool { return ttIfaceHas(dev.Interface, "198.18.0.1") }, dev.Interface+" to hold 198.18.0.1")
	t.Cleanup(func() {
		if t.Failed() {
			ttLogSystemTCPState(t)
		}
	})

	echo := ttServeLocal(t, ttEchoServer)
	rec := &ttDialRecorder{redirect: map[string]string{
		"1.1.1.1:8080":                echo,
		"[2606:4700:4700::1111]:8080": echo,
		ttUDPEchoTarget.String():      ttServeUDPEcho(t),
		ttUDP6EchoTarget.String():     ttServeUDPEcho(t),
	}}
	rec.logDialErrorsOnFailure(t)
	mux := netflow.NewServeMux()
	mux.Handle("tcp", ":7", netflow.RejectHandler())
	mux.Handle("tcp", "", &tcp.Handler{DialContext: rec.DialContext})
	// Nothing but Serve answers at the targets, whose prefixes are for documentation.
	for _, target := range []netip.AddrPort{ttUDPEchoTarget, ttUDP6EchoTarget} {
		mux.Handle("udp", target.Addr().String(), &udp.Handler{DialContext: rec.DialContext, ListenPacket: rec.ListenPacket})
		mux.Handle("icmp", target.Addr().String(), icmp.Echo{})
	}
	for _, address := range cfg.Addresses {
		mux.Handle("icmp", address.Addr().String(), icmp.Echo{})
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.Serve(ctx, dev, mux, tun.Options{MTU: cfg.MTU, Stack: st})
	}()

	t.Run("tcp4 echo", func(t *testing.T) { ttEchoVia(t, rec, "1.1.1.1:8080", "198.18.0.1") })
	t.Run("tcp6 echo", func(t *testing.T) {
		if !v6 {
			t.Skip("no IPv6 on the TUN")
		}
		ttEchoVia(t, rec, "[2606:4700:4700::1111]:8080", "fd00:6a77:7761::1")
	})
	t.Run("tcp4 many connections", func(t *testing.T) {
		for range 50 {
			conn, err := net.DialTimeout("tcp", "1.1.1.1:8080", 5*time.Second)
			if err != nil {
				t.Fatalf("dial 1.1.1.1:8080: %v", err)
			}
			ttEcho(t, conn, 4<<10)
			conn.Close()
		}
	})
	t.Run("tcp4 large echo", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", "1.1.1.1:8080", 5*time.Second)
		if err != nil {
			t.Fatalf("dial 1.1.1.1:8080: %v", err)
		}
		defer conn.Close()
		ttEcho(t, conn, 8<<20)
	})
	t.Run("tcp4 rejected", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", "1.1.1.1:7", 5*time.Second)
		if err == nil {
			conn.Close()
		}
		// Windows reports WSAECONNREFUSED, 10061.
		var errno syscall.Errno
		if !errors.Is(err, syscall.ECONNREFUSED) && !(errors.As(err, &errno) && errno == 10061) {
			t.Fatalf("dial 1.1.1.1:7 = %v, want the connection refused", err)
		}
	})
	t.Run("udp relayed", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			t.Fatalf("listen udp4: %v", err)
		}
		defer conn.Close()
		ttConeEchoFrom(t, conn, ttUDPEchoTarget)
		rec.wantDial(t, "udp", ttUDPEchoTarget.String(), "198.18.0.1")
	})
	t.Run("udp6 relayed", func(t *testing.T) {
		if !v6 {
			t.Skip("no IPv6 on the TUN")
		}
		conn, err := net.ListenUDP("udp6", nil)
		if err != nil {
			t.Fatalf("listen udp6: %v", err)
		}
		defer conn.Close()
		ttConeEchoFrom(t, conn, ttUDP6EchoTarget)
		rec.wantDial(t, "udp", ttUDP6EchoTarget.String(), "fd00:6a77:7761::1")
	})
	// The TUN's own addresses would not do: Linux and Windows answer for those without the TUN.
	t.Run("ping4", func(t *testing.T) {
		if ip := ttUDPEchoTarget.Addr().String(); !ttPingOK(t, ip) {
			t.Errorf("ping %s got no reply", ip)
		}
	})
	t.Run("ping6", func(t *testing.T) {
		if !v6 {
			t.Skip("no IPv6 on the TUN")
		}
		if ip := ttUDP6EchoTarget.Addr().String(); !ttPingOK(t, ip) {
			t.Errorf("ping %s got no reply", ip)
		}
	})

	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v, want %v", err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve still running 10s after cancel")
	}
}

// ttLogSystemTCPState logs what decides whether the system's TCP is reached: the routes to the peers of the TUN's addresses, and the firewall of Windows.
func ttLogSystemTCPState(t *testing.T) {
	t.Helper()
	var cmds [][]string
	switch runtime.GOOS {
	case "darwin":
		cmds = [][]string{{"/sbin/route", "-n", "get", "-inet", "198.18.0.2"}, {"/sbin/route", "-n", "get", "-inet6", "fd00:6a77:7761::2"}, {"/usr/sbin/netstat", "-rn"}}
	case "windows":
		cmds = [][]string{{"netsh", "advfirewall", "show", "allprofiles", "state"}, {"route", "print", "198.18.*"}, {"netsh", "interface", "ipv4", "show", "addresses"}}
	default:
		cmds = [][]string{{"ip", "route", "get", "198.18.0.2"}}
	}
	for _, argv := range cmds {
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		t.Logf("%q: %v\n%s", argv, err, out)
	}
}
