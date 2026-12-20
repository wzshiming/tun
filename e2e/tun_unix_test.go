//go:build darwin || linux

package e2e

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/netflow/defaultroute"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/privileged/launch"
)

// TestE2EHelper swaps launch.Launch, so it must not run in parallel.
func TestE2EHelper(t *testing.T) {
	ttGate(t)
	if privileged.IsElevated() {
		t.Skip("runs unprivileged")
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		t.Skipf("starts its helper with sudo -n: %v", err)
	}
	probe, cancelProbe := context.WithTimeout(context.Background(), 10*time.Second)
	err = exec.CommandContext(probe, sudo, "-n", "true").Run()
	cancelProbe()
	if err != nil {
		t.Skipf("starts its helper with sudo -n, which needs passwordless sudo: %v", err)
	}
	prev := launch.Launch
	t.Cleanup(func() { launch.Launch = prev })
	launch.Launch = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		cmd := exec.CommandContext(ctx, sudo, append([]string{"-n", exe}, args...)...)
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return ttExecProc{cmd}, nil
	}

	// Routing these alone keeps the runner's own traffic off the TUN.
	captured := ttPrefixes("1.1.1.1/32", "2606:4700:4700::1111/128", netip.PrefixFrom(ttUDPEchoTarget.Addr(), 32).String(), netip.PrefixFrom(ttConeSecondTarget.Addr(), 32).String(), netip.PrefixFrom(ttServed, 32).String())
	cfg := ttConfig(nil)
	cfg.Routes = captured

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dev := ttOpen(t, ctx, cfg)
	if len(dev.Warnings) != 0 {
		t.Fatalf("Open warned: %q", dev.Warnings)
	}
	if got, want := dev.Routes(), netset.PrefixesOf(captured...); !got.Equal(want) {
		t.Fatalf("dev.Routes = %v, want exactly %v", got, want)
	}
	echo := ttServeLocal(t, ttEchoServer)
	rec := &ttDialRecorder{
		redirect: map[string]string{
			"1.1.1.1:8080":                echo,
			"[2606:4700:4700::1111]:8080": echo,
			ttUDPEchoTarget.String():      ttServeUDPEcho(t),
			ttConeSecondTarget.String():   ttServeUDPEcho(t),
			"1.1.1.1:443":                 ttServeTLSWeb(t),
			ttQUICTarget.String():         ttServeQUICEcho(t),
		},
		dns: ttServeLocal(t, ttDNSServer),
	}
	rec.logDialErrorsOnFailure(t)
	errCh := ttServeDev(ctx, dev, cfg, rec)

	ttWaitFor(t, 10*time.Second, func() bool {
		return ttIfaceHas(dev.Interface, "198.18.0.1") && ttIfaceHas(dev.Interface, "fd00:6a77:7761::1")
	}, dev.Interface+" to hold 198.18.0.1 and fd00:6a77:7761::1")
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111", ttUDPEchoTarget.Addr().String(), ttConeSecondTarget.Addr().String(), ttServed.String()} {
		if got := ttRouteDev(t, ip); got != dev.Interface {
			t.Fatalf("route to %s leaves through %q, want %s", ip, got, dev.Interface)
		}
	}
	if got := ttRouteDev(t, "8.8.8.8"); got == dev.Interface {
		t.Errorf("route to 8.8.8.8 leaves through %s, want it left off the TUN", got)
	}

	t.Run("tcp4 echo", func(t *testing.T) { ttEchoVia(t, rec, "1.1.1.1:8080", "198.18.0.1") })
	t.Run("tcp6 echo", func(t *testing.T) { ttEchoVia(t, rec, "[2606:4700:4700::1111]:8080", "fd00:6a77:7761::1") })
	t.Run("https relayed", func(t *testing.T) {
		ttGetBody(t, "https://1.1.1.1/relayed", "HTTP/2.0 /relayed tls=true")
		rec.wantDial(t, "tcp", "1.1.1.1:443", "198.18.0.1")
	})
	t.Run("quic relayed", func(t *testing.T) {
		ttQUICEcho(t, ttQUICTarget)
		rec.wantDial(t, "udp", ttQUICTarget.String(), "198.18.0.1")
	})
	ttServedVia(t, rec)
	t.Run("dns over udp", func(t *testing.T) {
		ttDNSVia(t, "1.1.1.1:53")
		rec.wantDial(t, "tcp", "1.1.1.1:53", "")
	})
	t.Run("udp relayed", func(t *testing.T) {
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			t.Fatalf("listen udp4: %v", err)
		}
		defer conn.Close()
		ttConeEchoFrom(t, conn, ttUDPEchoTarget)
		ttConeEchoFrom(t, conn, ttConeSecondTarget)
		injected := []byte("from a source never sent to")
		ttConeAwait(t, conn, ttConeInjectedSource, injected, func() { rec.inject(t, ttConeInjectedSource, injected) })
		rec.wantDial(t, "udp", ttUDPEchoTarget.String(), "198.18.0.1")
		rec.wantDial(t, "udp", ttConeSecondTarget.String(), "198.18.0.1")
	})
	t.Run("udp without a handler is dropped", func(t *testing.T) {
		conn, err := net.Dial("udp", "1.1.1.1:9999")
		if err != nil {
			t.Fatalf("dial udp 1.1.1.1:9999: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write(make([]byte, 8)); err != nil {
			t.Fatalf("send to udp 1.1.1.1:9999: %v", err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Read(make([]byte, 64)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read from udp 1.1.1.1:9999 = %v, want a timeout with no reply and no ICMP port unreachable", err)
		}
		if dials := rec.dialsTo("1.1.1.1:9999"); len(dials) != 0 {
			t.Errorf("Serve dialed %+v, want UDP to port 9999 never dialed", dials)
		}
		// A Serve that died would also leave the datagram unanswered.
		select {
		case err := <-errCh:
			t.Fatalf("Serve returned %v while UDP to port 9999 went unanswered, want it still serving", err)
		default:
		}
	})
	t.Run("ping", func(t *testing.T) {
		for _, ip := range []string{"198.18.0.1", "fd00:6a77:7761::1"} {
			if !ttPingOK(t, ip) {
				t.Errorf("ping %s got no reply", ip)
			}
		}
	})
	t.Run("reconfigure", func(t *testing.T) {
		// 8.8.8.8 comes in and 1.1.1.1 leaves, while the device serves.
		routes := append(slices.DeleteFunc(slices.Clone(captured), func(p netip.Prefix) bool { return p.String() == "1.1.1.1/32" }), netip.MustParsePrefix("8.8.8.8/32"))
		to := dev.Config()
		to.Routes = routes
		if w, err := dev.Reconfigure(ctx, to); err != nil || len(w) != 0 {
			t.Fatalf("Reconfigure = %q, %v", w, err)
		}
		if got := ttRouteDev(t, "8.8.8.8"); got != dev.Interface {
			t.Errorf("route to 8.8.8.8 leaves through %q after Reconfigure, want %s", got, dev.Interface)
		}
		if got := ttRouteDev(t, "1.1.1.1"); got == dev.Interface {
			t.Errorf("route to 1.1.1.1 leaves through %s after Reconfigure, want it off the TUN", got)
		}
		if got, want := dev.Routes(), netset.PrefixesOf(routes...); !got.Equal(want) {
			t.Errorf("dev.Routes = %v, want %v", got, want)
		}
	})

	ttTeardown(t, cancel, errCh, dev)
	conn, err := net.DialTimeout("tcp", echo, 5*time.Second)
	if err != nil {
		t.Fatalf("dial the echo server at %s after teardown: %v", echo, err)
	}
	defer conn.Close()
	ttEcho(t, conn, 1<<10)
}

func TestE2ERoot(t *testing.T) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root")
	}
	phys, err := defaultroute.Interface("ip4")
	if err != nil {
		t.Skipf("no IPv4 default route for the bypass dialer: %v", err)
	}
	// Loopback, the private ranges, IPv6 link-local and ULA stay off the TUN.
	cfg := ttConfig(ttPrefixes("127.0.0.1/32", "::1/128", "192.168.0.0/16", "10.0.0.0/8", "fe80::/64", "fd00::/8"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ttLogRoutes(t, "before Open", phys.Name)
	dev := ttOpen(t, ctx, cfg)
	if len(dev.Warnings) != 0 {
		t.Fatalf("Open warned: %q", dev.Warnings)
	}
	capture := dev.Routes()
	if len(capture.Prefixes()) <= 20 {
		t.Fatalf("dev.Routes = %v, want more than 20 routes", capture)
	}
	for _, kept := range ttPrefixes("10.0.0.0/8", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/128", "::1/128") {
		if capture.Overlaps(kept) {
			t.Fatalf("capture %v overlaps %v, which must stay off the TUN", capture, kept)
		}
	}
	rec := &ttDialRecorder{base: bypass.NewDialer(dev.Routes)}
	rec.logDialErrorsOnFailure(t)
	// Sockets bound to phys need a default route scoped to it; the "\n" keeps en1 from matching en10.
	if scoped := ttLogRoutes(t, "after Open", phys.Name); runtime.GOOS == "darwin" && !strings.Contains(scoped, "interface: "+phys.Name+"\n") {
		t.Errorf("route -n get -inet -ifscope %s 1.1.1.1 found no route through %s, want the default route Open scopes to it", phys.Name, phys.Name)
	}
	errCh := ttServeDev(ctx, dev, cfg, rec)

	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "140.82.112.3"} {
		if got := ttRouteDev(t, ip); got != dev.Interface {
			t.Fatalf("route to %s leaves through %q, want %s", ip, got, dev.Interface)
		}
	}
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "169.254.169.254"} {
		if got := ttRouteDev(t, ip); got == dev.Interface {
			t.Errorf("route to %s leaves through %s, want it left off the TUN", ip, got)
		}
	}

	if err := ttGet(t, "https://1.1.1.1/", 20*time.Second); err != nil {
		t.Errorf("GET https://1.1.1.1/ through %s: %v", dev.Interface, err)
	}
	rec.wantDial(t, "tcp", "1.1.1.1:443", "198.18.0.1")
	// Its name resolves through whatever resolver the runner has, so a failure is only logged.
	if err := ttGet(t, "https://api.github.com/", 15*time.Second); err != nil {
		t.Logf("GET https://api.github.com/ through %s: %v", dev.Interface, err)
	}
	if !ttPingOK(t, "198.18.0.1") {
		t.Error("ping 198.18.0.1 got no reply")
	}
	ttLocalConnect(t, "198.18.0.1")
	ttLocalConnect(t, "fd00:6a77:7761::1")
	ttBoundCapture(t, rec, phys, "1.1.1.1:443")
	ttServedVia(t, rec)

	ttTeardown(t, cancel, errCh, dev)
	if err := ttGet(t, "https://1.1.1.1/", 20*time.Second); err != nil {
		t.Errorf("GET https://1.1.1.1/ after teardown: %v", err)
	}
}

// ttTeardown stops Serve and closes dev, then waits for its interface and its route to 1.1.1.1 to go.
func ttTeardown(t *testing.T, cancel context.CancelFunc, errCh <-chan error, dev *tun.Device) {
	t.Helper()
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v, want %v", err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve still running 10s after cancel")
	}
	dev.Close()
	ttWaitFor(t, 10*time.Second, func() bool {
		_, err := net.InterfaceByName(dev.Interface)
		return err != nil && ttRouteDev(t, "1.1.1.1") != dev.Interface
	}, dev.Interface+" and its route to 1.1.1.1 to go away")
}

// ttPingOK reports whether ip answers one ICMP echo within a few seconds.
func ttPingOK(t *testing.T, ip string) bool {
	t.Helper()
	name, args := "ping", []string{"-c", "1", "-W", "3", ip}
	switch v6 := netip.MustParseAddr(ip).Is6(); {
	case runtime.GOOS == "darwin" && v6:
		// ping6 has no timeout flag; the context bounds it.
		name, args = "ping6", []string{"-c", "1", ip}
	case runtime.GOOS == "darwin":
		args = []string{"-c", "1", "-t", "3", ip}
	case v6:
		args = []string{"-6", "-c", "1", "-W", "3", ip}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		t.Logf("look up %s: %v", name, err)
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		t.Logf("%s %q: %v\n%s", path, args, err, out)
	}
	return err == nil
}
