package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/icmp"
	"github.com/wzshiming/netflow/handler/tcp"
	"github.com/wzshiming/netflow/handler/udp"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/elevated"
	"github.com/wzshiming/tun/internal/stack"
)

// ttDNSQuery is a DNS query for the A record of example.com.
const ttDNSQuery = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"

// ttCaptureLab is a capture list covering only the benchmarking and documentation ranges.
var ttCaptureLab = netset.PrefixesOf(netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("2001:db8::/32"))

// ttCaptureLabFunc is ttCaptureLab as package bypass takes it.
func ttCaptureLabFunc() netset.Prefixes { return ttCaptureLab }

// ttUDPEchoTarget is a TEST-NET-2 destination whose prefix ttServeDev relays, which tests redirect to a loopback echo server.
var ttUDPEchoTarget = netip.MustParseAddrPort("198.51.100.1:5000")

// ttConeSecondTarget is a second echo target on ttUDPEchoTarget's port, and ttConeInjectedSource a source the client never sends to.
var (
	ttConeSecondTarget   = netip.MustParseAddrPort("198.51.100.2:5000")
	ttConeInjectedSource = netip.MustParseAddrPort("198.51.100.3:7")
)

// ttGate skips the test, which changes the host's interfaces, routes or sockets, unless TUN_E2E=1.
func ttGate(t *testing.T) {
	t.Helper()
	if os.Getenv("TUN_E2E") != "1" {
		t.Skip("changes the host's interfaces and routes; set TUN_E2E=1 to run")
	}
	// CreateTUN would write the interface name to the file this names.
	os.Unsetenv("WG_TUN_NAME_FILE")
}

// ttExecProc is an elevate.Proc for a helper started with exec, mapping a non-zero exit to *elevate.ExitError.
type ttExecProc struct{ cmd *exec.Cmd }

func (p ttExecProc) Wait() error {
	err := p.cmd.Wait()
	if ee, ok := errors.AsType[*exec.ExitError](err); ok {
		return &elevate.ExitError{Code: ee.ExitCode()}
	}
	return err
}

// ttConfig is the TUN every e2e test opens, with the default routes, as cmd/tun gives by default, less bypass.
func ttConfig(bypass []netip.Prefix) tun.Config {
	addresses := ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")
	return tun.Config{Addresses: addresses, MTU: 1500, Routes: tun.DefaultRoutes(addresses).Difference(netset.PrefixesOf(bypass...)).Prefixes()}
}

func ttPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

// ttWaitFor polls cond every 200ms and fails t unless it holds within timeout.
func ttWaitFor(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited %v for %s", timeout, msg)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ttOpen opens cfg's TUN and fails t on an error; the TUN closes when t ends or after 3 minutes.
func ttOpen(t *testing.T, ctx context.Context, cfg tun.Config) *tun.Device {
	t.Helper()
	dev, err := elevated.Open(ctx, nil, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// Should the test hang, closing the TUN still removes its interface and routes.
	watchdog := time.AfterFunc(3*time.Minute, func() { dev.Close() })
	t.Cleanup(func() {
		watchdog.Stop()
		dev.Close()
	})
	t.Logf("opened %s, warnings %q", dev.Interface, dev.Warnings)
	return dev
}

// ttServeDev runs stack.Serve on dev until ctx ends, relaying TCP, DNS and, full cone, UDP to ttUDPEchoTarget's TEST-NET-2 prefix through dialer, and answering the ICMP echo to cfg's addresses and what ttHandleServed mounts; the channel receives its result.
func ttServeDev(ctx context.Context, dev *tun.Device, cfg tun.Config, dialer *ttDialRecorder) <-chan error {
	mux := netflow.NewServeMux()
	mux.Handle("tcp", "", &tcp.Handler{DialContext: dialer.DialContext})
	mirror := &dns.Handler{DialContext: dialer.DialContext}
	mux.Handle("udp", ":53", mirror)
	mux.Handle("tcp", ":53", mirror)
	mux.Handle("udp", "198.51.100.0/24", &udp.Handler{DialContext: dialer.DialContext, ListenPacket: dialer.ListenPacket})
	for _, address := range cfg.Addresses {
		mux.Handle("icmp", address.Addr().String(), icmp.Echo{})
	}
	ttHandleServed(ctx, mux)
	errCh := make(chan error, 1)
	go func() {
		errCh <- stack.Serve(ctx, dev, mux, stack.Options{MTU: cfg.MTU})
	}()
	return errCh
}

// ttIfaceHas reports whether the interface name holds the address ip.
func ttIfaceHas(name, ip string) bool {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	want := netip.MustParseAddr(ip)
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		if !ok {
			return false
		}
		got, ok := netip.AddrFromSlice(n.IP)
		return ok && got.Unmap() == want
	})
}

// ttDial is one dial Serve made through a ttDialRecorder.
type ttDial struct{ network, address, client string }

// ttDialRecorder records Serve's dials; with redirect set it connects them to local fakes instead of base.
type ttDialRecorder struct {
	base netflow.Dialer
	// redirect maps destinations to the loopback addresses standing in for them; any other port 53 goes to dns.
	redirect map[string]string
	dns      string

	mu       sync.Mutex
	dials    []ttDial
	dialErrs []string
	sockets  []*ttConeSocket
}

func (r *ttDialRecorder) DialContext(ctx context.Context, network, address string) (conn net.Conn, err error) {
	dial := ttDial{network: network, address: address}
	if client := netflow.ClientAddr(ctx); client != nil {
		dial.client = client.String()
	}
	r.mu.Lock()
	r.dials = append(r.dials, dial)
	r.mu.Unlock()
	defer func() {
		if err != nil {
			r.mu.Lock()
			r.dialErrs = append(r.dialErrs, fmt.Sprintf("%+v: %v", dial, err))
			r.mu.Unlock()
		}
	}()
	if len(r.redirect) == 0 {
		return r.base.DialContext(ctx, network, address)
	}
	target, ok := r.redirect[address]
	if _, port, _ := net.SplitHostPort(address); !ok && port == "53" {
		target, ok = r.dns, true
	}
	if !ok {
		return nil, fmt.Errorf("tt: nothing stands in for %s", address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, target)
}

// ListenPacket opens a loopback socket standing in for a session's socket: it sends to each redirected destination's stand-in and reports a stand-in's datagrams as from its destination, recording each destination as a "udp" dial on its first datagram.
func (r *ttDialRecorder) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	if len(r.redirect) == 0 {
		return nil, fmt.Errorf("tt: no stand-ins to listen for %s %s", network, address)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &ttConeSocket{PacketConn: pc, rec: r, toStandIn: make(map[string]string), fromStandIn: make(map[string]netip.AddrPort)}
	if client := netflow.ClientAddr(ctx); client != nil {
		s.client = client.String()
	}
	for dest, standIn := range r.redirect {
		if ap, err := netip.ParseAddrPort(dest); err == nil {
			s.toStandIn[ap.String()] = standIn
			s.fromStandIn[standIn] = ap
		}
	}
	r.mu.Lock()
	r.sockets = append(r.sockets, s)
	r.mu.Unlock()
	return s, nil
}

// inject sends payload to every socket ListenPacket opened so far, each to report it as from source.
func (r *ttDialRecorder) inject(t *testing.T, source netip.AddrPort, payload []byte) {
	t.Helper()
	from, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen to inject from %v: %v", source, err)
	}
	defer from.Close()
	r.mu.Lock()
	sockets := slices.Clone(r.sockets)
	r.mu.Unlock()
	if len(sockets) == 0 {
		t.Fatalf("no session socket to inject a datagram from %v into", source)
	}
	for _, s := range sockets {
		s.mu.Lock()
		s.fromStandIn[from.LocalAddr().String()] = source
		s.mu.Unlock()
		if _, err := from.WriteTo(payload, s.LocalAddr()); err != nil {
			t.Fatalf("inject a datagram from %v: %v", source, err)
		}
	}
}

// ttConeSocket is the loopback session socket ttDialRecorder.ListenPacket returns.
type ttConeSocket struct {
	net.PacketConn
	rec    *ttDialRecorder
	client string

	mu          sync.Mutex
	toStandIn   map[string]string
	fromStandIn map[string]netip.AddrPort
	sent        map[string]bool
}

func (s *ttConeSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("tt: write to %T %v", addr, addr)
	}
	ap := udpAddr.AddrPort()
	dest := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	s.mu.Lock()
	standIn, ok := s.toStandIn[dest]
	first := ok && !s.sent[dest]
	if first {
		if s.sent == nil {
			s.sent = make(map[string]bool)
		}
		s.sent[dest] = true
	}
	s.mu.Unlock()
	if !ok {
		err := fmt.Errorf("tt: nothing stands in for %s", dest)
		s.rec.mu.Lock()
		s.rec.dialErrs = append(s.rec.dialErrs, err.Error())
		s.rec.mu.Unlock()
		return 0, err
	}
	if first {
		s.rec.mu.Lock()
		s.rec.dials = append(s.rec.dials, ttDial{network: "udp", address: dest, client: s.client})
		s.rec.mu.Unlock()
	}
	to, err := net.ResolveUDPAddr("udp4", standIn)
	if err != nil {
		return 0, err
	}
	return s.PacketConn.WriteTo(b, to)
}

func (s *ttConeSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.PacketConn.ReadFrom(b)
		if err != nil {
			return n, nil, err
		}
		s.mu.Lock()
		source, ok := s.fromStandIn[from.String()]
		s.mu.Unlock()
		if ok {
			return n, net.UDPAddrFromAddrPort(source), nil
		}
	}
}

// dialsTo returns the recorded dials to address.
func (r *ttDialRecorder) dialsTo(address string) []ttDial {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(r.dials), func(d ttDial) bool { return d.address != address })
}

// logDialErrorsOnFailure logs the failed dials from t's cleanup once t has failed, as Serve's goroutines may outlive t.
func (r *ttDialRecorder) logDialErrorsOnFailure(t *testing.T) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		r.mu.Lock()
		errs := slices.Clone(r.dialErrs)
		r.mu.Unlock()
		t.Logf("%d failed dials:\n%s", len(errs), strings.Join(errs, "\n"))
	})
}

// wantDial fails t unless Serve dialed network address for a client on clientHost, or for any client when clientHost is empty.
func (r *ttDialRecorder) wantDial(t *testing.T, network, address, clientHost string) {
	t.Helper()
	dials := r.dialsTo(address)
	for _, d := range dials {
		host, _, _ := net.SplitHostPort(d.client)
		if d.network == network && (clientHost == "" || host == clientHost) {
			return
		}
	}
	t.Errorf("dials to %s = %+v, want a %s dial from client host %q", address, dials, network, clientHost)
}

// ttServeLocal serves each connection to a new 127.0.0.1 listener with handle and returns the listener's address.
func ttServeLocal(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	return ln.Addr().String()
}

func ttEchoServer(conn net.Conn) { io.Copy(conn, conn) }

// ttServeUDPEcho answers every datagram to a new 127.0.0.1 UDP socket with the same datagram and returns the socket's address.
func ttServeUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on udp 127.0.0.1: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// ttConeEchoFrom sends a random datagram from conn, an unconnected socket, to target and fails t unless the same datagram comes back from target within 5s.
func ttConeEchoFrom(t *testing.T, conn *net.UDPConn, target netip.AddrPort) {
	t.Helper()
	want := make([]byte, 512)
	rand.Read(want)
	ttConeAwait(t, conn, target, want, func() {
		if _, err := conn.WriteToUDPAddrPort(want, target); err != nil {
			t.Fatalf("send a datagram to udp %s: %v", target, err)
		}
	})
}

// ttConeAwait calls send each second until conn reads want from source, failing t after 5s; datagrams from elsewhere or with other bytes are skipped.
func ttConeAwait(t *testing.T, conn *net.UDPConn, source netip.AddrPort, want []byte, send func()) {
	t.Helper()
	got := make([]byte, 65535)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		send()
		wait := time.Now().Add(time.Second)
		if wait.After(deadline) {
			wait = deadline
		}
		conn.SetReadDeadline(wait)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(got)
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("read a datagram from %v: %v", source, err)
				}
				break
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if from == source && bytes.Equal(got[:n], want) {
				return
			}
			t.Logf("skipped a %d-byte datagram from %v while awaiting one from %v", n, from, source)
		}
	}
	t.Fatalf("no %d-byte datagram from %v within 5s", len(want), source)
}

// ttDNSServer answers each length-framed DNS message with the same message marked as a response.
func ttDNSServer(conn net.Conn) {
	var size [2]byte
	for {
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		if len(msg) > 2 {
			msg[2] |= 0x80
		}
		if _, err := conn.Write(append(size[:], msg...)); err != nil {
			return
		}
	}
}

// ttEchoVia dials address through the TUN, echoes 64 KiB and checks Serve dialed it for clientHost.
func ttEchoVia(t *testing.T, rec *ttDialRecorder, address, clientHost string) {
	t.Helper()
	var conn net.Conn
	// A fresh IPv6 address may stay tentative for a moment, which fails a dial at once.
	ttWaitFor(t, 10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err != nil {
			t.Logf("dial %s: %v", address, err)
			return false
		}
		conn = c
		return true
	}, "a connection to "+address)
	defer conn.Close()
	ttEcho(t, conn, 64<<10)
	rec.wantDial(t, "tcp", address, clientHost)
}

// ttEcho fails t unless size random bytes written to conn come back unchanged within 5s.
func ttEcho(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	want := make([]byte, size)
	rand.Read(want)
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(want)
		written <- err
	}()
	got := make([]byte, size)
	_, err := io.ReadFull(conn, got)
	if werr := <-written; err == nil {
		err = werr
	}
	if err != nil {
		t.Fatalf("echo %d bytes via %v: %v", size, conn.RemoteAddr(), err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo %d bytes via %v: the bytes came back changed", size, conn.RemoteAddr())
	}
}

// ttDNSVia sends ttDNSQuery to address over UDP and fails t unless the fake's response comes back within 5s.
func ttDNSVia(t *testing.T, address string) {
	t.Helper()
	conn, err := net.Dial("udp", address)
	if err != nil {
		t.Fatalf("dial udp %s: %v", address, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(ttDNSQuery)); err != nil {
		t.Fatalf("send the DNS query to %s: %v", address, err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 512)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatalf("read the DNS reply from %s: %v", address, err)
	}
	want := []byte(ttDNSQuery)
	want[2] |= 0x80
	if !bytes.Equal(reply[:n], want) {
		t.Fatalf("DNS reply from %s = %x, want %x", address, reply[:n], want)
	}
}

// ttGet fetches url on a new connection without following redirects and logs the status.
func ttGet(t *testing.T, url string, timeout time.Duration) error {
	t.Helper()
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       timeout,
	}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	t.Logf("GET %s: %s", url, resp.Status)
	return nil
}

// ttTool returns the first of paths that exists, as the library itself picks it, or else name found in PATH.
func ttTool(name string, paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	path, _ := exec.LookPath(name)
	return path
}

// ttRouteTool is the route command the library configures the TUN with on macOS.
func ttRouteTool() string { return ttTool("route", "/sbin/route") }

// ttRouteDev returns the interface a macOS or Linux host routes ip through, asking a Linux kernel over netlink,, or "" when it has no route.
func ttRouteDev(t *testing.T, ip string) string {
	t.Helper()
	if runtime.GOOS == "linux" {
		dev, err := ttKernelRoute(netip.MustParseAddr(ip))
		if err != nil {
			t.Logf("route to %s: %v", ip, err)
		}
		return dev
	}
	route := ttRouteTool()
	argv, key := []string{route, "-n", "get", ip}, "interface:"
	if netip.MustParseAddr(ip).Is6() {
		argv = []string{route, "-n", "get", "-inet6", ip}
	}
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	fields := strings.Fields(string(out))
	if i := slices.Index(fields, key); err == nil && i >= 0 && i+1 < len(fields) {
		return fields[i+1]
	}
	t.Logf("%q: %v\n%s", argv, err, out)
	return ""
}

// ttLogRoutes logs the host's route to 1.1.1.1 and, on macOS, the one scoped to phys and the IPv4 defaults; it returns the scoped lookup.
func ttLogRoutes(t *testing.T, when, phys string) (scoped string) {
	t.Helper()
	logOutput := func(what, out string, err error) {
		t.Helper()
		var lines []string
		for line := range strings.Lines(out) {
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, line)
			}
		}
		msg := strings.Join(lines, "; ")
		if err != nil {
			msg += fmt.Sprintf(" (error: %v)", err)
		}
		t.Logf("%s, %s: %s", when, what, msg)
	}
	run := func(argv ...string) string {
		t.Helper()
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		logOutput(strings.Join(argv, " "), string(out), err)
		return string(out)
	}
	if runtime.GOOS == "linux" {
		dev, err := ttKernelRoute(netip.MustParseAddr("1.1.1.1"))
		logOutput("route to 1.1.1.1", dev, err)
		return ""
	}
	route := ttRouteTool()
	run(route, "-n", "get", "-inet", "1.1.1.1")
	scoped = run(route, "-n", "get", "-inet", "-ifscope", phys, "1.1.1.1")
	netstat, err := exec.LookPath("netstat")
	if err != nil {
		t.Logf("%s, look up netstat: %v", when, err)
		return scoped
	}
	out, err := exec.Command(netstat, "-rn", "-f", "inet").CombinedOutput()
	var defaults []string
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "default") {
			defaults = append(defaults, line)
		}
	}
	logOutput(netstat+" -rn -f inet, its default lines", strings.Join(defaults, "\n"), err)
	return scoped
}

// ttLocalConnect checks that a connection from the machine to a listener on ip, an address of the TUN, opens: what the
// machine sends to its own address reaches its sockets, as the answer of a transparent proxy to a connection that left
// from the address of the TUN does. Where the system sends it into the TUN, as macOS does, Serve writes it back.
func ttLocalConnect(t *testing.T, ip string) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Errorf("listen on %s: %v", ip, err)
		return
	}
	defer ln.Close()
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, err = conn.Write([]byte("local"))
			conn.Close()
		}
		accepted <- err
	}()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Errorf("dial %s from the machine: %v", ln.Addr(), err)
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "local" {
		t.Errorf("read from %s = %q, %v; want local", ln.Addr(), got, err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Errorf("accept on %s: %v", ln.Addr(), err)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("the listener on %s accepted nothing", ln.Addr())
	}
}

// ttBoundCapture checks that a connection to address from a socket bound to an IPv4 address of phys, the interface of
// the default route, goes through the TUN: Serve dials it for that address. A socket bound so, as WebRTC binds one to
// each interface, would otherwise leave through phys past the TUN.
func ttBoundCapture(t *testing.T, rec *ttDialRecorder, phys *net.Interface, address string) {
	t.Helper()
	var local netip.Addr
	addrs, _ := phys.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
			local = p.Addr()
			break
		}
	}
	if !local.IsValid() {
		t.Errorf("%s holds no IPv4 address to bind", phys.Name)
		return
	}
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: local.AsSlice()}}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if conn, err := dialer.Dial("tcp4", address); err == nil {
			conn.Close()
		}
		for _, d := range rec.dialsTo(address) {
			if host, _, _ := net.SplitHostPort(d.client); host == local.String() {
				return
			}
		}
	}
	t.Errorf("a connection to %s from a socket bound to %s of %s left past the TUN: dials %+v", address, local, phys.Name, rec.dialsTo(address))
}
