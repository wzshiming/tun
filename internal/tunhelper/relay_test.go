package tunhelper

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
)

// ttRelayFakeDev is a wgtun.Device whose Read yields the packets sent to in and whose Write sends the packets to out.
type ttRelayFakeDev struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
}

func ttRelayNewFakeDev() *ttRelayFakeDev {
	return &ttRelayFakeDev{in: make(chan []byte), out: make(chan []byte, 16), closed: make(chan struct{})}
}

func (d *ttRelayFakeDev) File() *os.File { return nil }

func (d *ttRelayFakeDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p, ok := <-d.in:
		if !ok {
			return 0, errors.New("tt: fake device failed")
		}
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *ttRelayFakeDev) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		select {
		case d.out <- bytes.Clone(b[offset:]):
		case <-d.closed:
			return 0, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func (d *ttRelayFakeDev) MTU() (int, error)          { return 1500, nil }
func (d *ttRelayFakeDev) Name() (string, error)      { return "fake0", nil }
func (d *ttRelayFakeDev) Events() <-chan wgtun.Event { return nil }
func (d *ttRelayFakeDev) BatchSize() int             { return 1 }

func (d *ttRelayFakeDev) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

// ttRelayRead reads one packet from dev within 5s.
func ttRelayRead(t *testing.T, dev wgtun.Device) ([]byte, error) {
	t.Helper()
	type result struct {
		p   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		bufs, sizes := [][]byte{make([]byte, 16+65535)}, make([]int, 1)
		n, err := dev.Read(bufs, sizes, 16)
		if err == nil && n != 1 {
			err = errors.New("tt: Read returned no packet")
		}
		done <- result{bufs[0][16 : 16+sizes[0]], err}
	}()
	select {
	case r := <-done:
		return r.p, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Read still blocked after 5s")
		return nil, nil
	}
}

// ttRelayProc is a fake elevate.Proc whose Wait returns err once done is closed.
type ttRelayProc struct {
	done chan struct{}
	err  error
}

func (p *ttRelayProc) Wait() error {
	<-p.done
	return p.err
}

// ttRelayExit is what elevate's Wait returns for a helper exiting with code.
func ttRelayExit(code int) error {
	if code == 0 {
		return nil
	}
	return &elevate.ExitError{Code: code}
}

// ttRelaySwapLaunch routes ttLaunch to launch until t ends, so its callers must not run in parallel.
func ttRelaySwapLaunch(t *testing.T, launch func(context.Context, string, []string) (elevate.Proc, error)) {
	t.Helper()
	prev := ttLaunch
	t.Cleanup(func() { ttLaunch = prev })
	ttLaunch = launch
}

// ttRelayLaunch returns a launch that records its arguments and runs serveHelper in a goroutine, connected back as Helper is.
func ttRelayLaunch(open func(context.Context, netconf.Config) (*device.Device, error), gotArgs *[]string) func(context.Context, string, []string) (elevate.Proc, error) {
	return func(_ context.Context, exe string, args []string) (elevate.Proc, error) {
		*gotArgs = append([]string{exe}, args...)
		proc := &ttRelayProc{done: make(chan struct{})}
		go func() {
			defer close(proc.done)
			if len(args) < 1 || args[0] != HelperCommand {
				proc.err = ttRelayExit(2)
				return
			}
			conn, rest, err := connect.Dial(context.Background(), args[1:])
			if err != nil || len(rest) != 0 {
				proc.err = ttRelayExit(1)
				return
			}
			proc.err = ttRelayExit(serveHelper(conn, open))
		}()
		return proc, nil
	}
}

func TestOpenViaRelayReturnsRelayedDevice(t *testing.T) {
	fake := ttRelayNewFakeDev()
	var gotCfg netconf.Config
	open := func(_ context.Context, cfg netconf.Config) (*device.Device, error) {
		gotCfg = cfg
		return &device.Device{Device: fake, Interface: "tun", Warnings: []string{"w1"}}, nil
	}
	var args []string
	cfg := ttDefaultConfig()
	cfg.Name = "tt0"
	ttRelaySwapLaunch(t, ttRelayLaunch(open, &args))
	dev, err := openViaRelay(t.Context(), cfg, ttStartExe("/x/app.exe"))
	if err != nil {
		t.Fatalf("openViaRelay: %v", err)
	}
	defer dev.Close()
	// What follows HelperCommand is where to connect back, which connect.Dial took above, and nothing of the helper's own.
	if len(args) != 3 || args[0] != "/x/app.exe" || args[1] != HelperCommand || !filepath.IsAbs(args[2]) {
		t.Fatalf("launch got %q, want [/x/app.exe tun-helper <the Args of an connect.Listener>]", args)
	}
	if dev.Interface != "tun" || len(dev.Warnings) != 1 || dev.Warnings[0] != "w1" {
		t.Errorf("Device Interface, Warnings = %q, %q, want tun, [w1]", dev.Interface, dev.Warnings)
	}
	if gotCfg.Name != cfg.Name || gotCfg.MTU != cfg.MTU || len(gotCfg.Addresses) != 2 || !slices.Equal(gotCfg.Routes, cfg.Routes) {
		t.Errorf("helper opened %+v, want %+v", gotCfg, cfg)
	}
	if mtu, _ := dev.MTU(); mtu != cfg.MTU {
		t.Errorf("MTU = %d, want %d", mtu, cfg.MTU)
	}

	go func() { fake.in <- []byte("ping") }()
	if got, err := ttRelayRead(t, dev); err != nil || string(got) != "ping" {
		t.Errorf("Read = %q, %v, want ping", got, err)
	}
	if _, err := dev.Write([][]byte{[]byte("pong")}, 0); err != nil {
		t.Fatalf("Write: %v", err)
	}
	select {
	case got := <-fake.out:
		if string(got) != "pong" {
			t.Errorf("device got %q, want pong", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("device got no packet within 5s")
	}

	dev.Close()
	select {
	case <-fake.closed:
	case <-time.After(5 * time.Second):
		t.Error("helper did not close its device 5s after the relay closed")
	}
}

// ttRelayHeldProc is an elevate.Proc that exits only once its helper has returned and release is closed.
type ttRelayHeldProc struct {
	elevate.Proc
	release chan struct{}
}

func (p *ttRelayHeldProc) Wait() error {
	err := p.Proc.Wait()
	<-p.release
	return err
}

// ttRelayOpenHeld opens a relayed device whose helper process lingers until release is closed.
func ttRelayOpenHeld(t *testing.T, release chan struct{}) *device.Device {
	t.Helper()
	open := func(context.Context, netconf.Config) (*device.Device, error) {
		return &device.Device{Device: ttRelayNewFakeDev(), Interface: "tun"}, nil
	}
	var args []string
	inner := ttRelayLaunch(open, &args)
	launch := func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		proc, err := inner(ctx, exe, args)
		if err != nil {
			return nil, err
		}
		return &ttRelayHeldProc{proc, release}, nil
	}
	ttRelaySwapLaunch(t, launch)
	dev, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x"))
	if err != nil {
		t.Fatalf("openViaRelay: %v", err)
	}
	return dev
}

func TestRelayCloseWaitsForTheHelperToExit(t *testing.T) {
	release := make(chan struct{})
	dev := ttRelayOpenHeld(t, release)
	closed := make(chan error, 1)
	go func() { closed <- dev.Close() }()
	select {
	case <-closed:
		t.Fatal("Close returned while the helper process still ran")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close still blocked 5s after the helper exited")
	}
}

// ttRelayCtxProc is an elevate.Proc whose Wait, like elevate's on Windows, returns the launch ctx's error once it is done, and otherwise exits once release is closed.
type ttRelayCtxProc struct {
	elevate.Proc
	ctx     context.Context
	release chan struct{}
}

func (p *ttRelayCtxProc) Wait() error {
	select {
	case <-p.ctx.Done():
		return p.ctx.Err()
	case <-p.release:
		return p.Proc.Wait()
	}
}

func TestRelayCloseWaitsForTheHelperAfterOpensCtxIsCancelled(t *testing.T) {
	open := func(context.Context, netconf.Config) (*device.Device, error) {
		return &device.Device{Device: ttRelayNewFakeDev(), Interface: "tun"}, nil
	}
	var args []string
	inner := ttRelayLaunch(open, &args)
	release := make(chan struct{})
	ttRelaySwapLaunch(t, func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		proc, err := inner(ctx, exe, args)
		if err != nil {
			return nil, err
		}
		return &ttRelayCtxProc{proc, ctx, release}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	dev, err := openViaRelay(ctx, ttDefaultConfig(), ttStartExe("x"))
	cancel()
	if err != nil {
		t.Fatalf("openViaRelay: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- dev.Close() }()
	select {
	case <-closed:
		close(release)
		t.Fatal("Close returned while the helper process still ran, taking the cancelled Open ctx for its exit")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close still blocked 5s after the helper exited")
	}
}

func TestRelayCloseGivesUpOnAHelperThatDoesNotExit(t *testing.T) {
	prev := helperExitTimeout
	helperExitTimeout = 100 * time.Millisecond
	t.Cleanup(func() { helperExitTimeout = prev })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	dev := ttRelayOpenHeld(t, release)
	start := time.Now()
	closed := make(chan error, 1)
	go func() { closed <- dev.Close() }()
	select {
	case <-closed:
		if d := time.Since(start); d < helperExitTimeout {
			t.Errorf("Close returned after %v, want it to wait %v for the helper", d, helperExitTimeout)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close still blocked 5s on a helper that does not exit")
	}
}

func TestOpenViaRelaySurfacesReplyError(t *testing.T) {
	open := func(context.Context, netconf.Config) (*device.Device, error) {
		return nil, errors.New("no adapter today")
	}
	var args []string
	ttRelaySwapLaunch(t, ttRelayLaunch(open, &args))
	_, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x"))
	if err == nil || !strings.Contains(err.Error(), "no adapter today") {
		t.Errorf("openViaRelay = %v, want the helper's error", err)
	}
}

func TestOpenViaRelayPassesLaunchError(t *testing.T) {
	ttRelaySwapLaunch(t, func(context.Context, string, []string) (elevate.Proc, error) { return nil, elevate.ErrDenied })
	if _, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x")); !errors.Is(err, elevate.ErrDenied) {
		t.Errorf("openViaRelay = %v, want elevate.ErrDenied", err)
	}
}

// ttRelayExitedLaunch returns a launch whose helper has already exited with Wait returning err.
func ttRelayExitedLaunch(err error) func(context.Context, string, []string) (elevate.Proc, error) {
	return func(context.Context, string, []string) (elevate.Proc, error) {
		proc := &ttRelayProc{done: make(chan struct{}), err: err}
		close(proc.done)
		return proc, nil
	}
}

func TestOpenViaRelayReportsHelperExitCode(t *testing.T) {
	ttRelaySwapLaunch(t, ttRelayExitedLaunch(&elevate.ExitError{Code: 7, Stderr: "boom"}))
	_, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x"))
	if ee, ok := errors.AsType[*elevate.ExitError](err); !ok || ee.Code != 7 || !strings.Contains(err.Error(), "exited before connecting") {
		t.Errorf("openViaRelay = %v, want an *elevate.ExitError of code 7 saying the helper exited before connecting", err)
	}
}

func TestOpenViaRelayReportsACleanHelperExitBeforeConnecting(t *testing.T) {
	ttRelaySwapLaunch(t, ttRelayExitedLaunch(nil))
	_, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x"))
	if err == nil || !strings.Contains(err.Error(), "exited before connecting") {
		t.Errorf("openViaRelay = %v, want an error saying the helper exited before connecting", err)
	}
}

func TestOpenViaRelayReturnsErrDeniedFromWait(t *testing.T) {
	ttRelaySwapLaunch(t, ttRelayExitedLaunch(elevate.ErrDenied))
	if _, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x")); !errors.Is(err, elevate.ErrDenied) {
		t.Errorf("openViaRelay = %v, want elevate.ErrDenied", err)
	}
}

func TestOpenViaRelayReturnsOnCancelDuringPrompt(t *testing.T) {
	prompt := make(chan struct{})
	t.Cleanup(func() { close(prompt) })
	ttRelaySwapLaunch(t, func(context.Context, string, []string) (elevate.Proc, error) {
		<-prompt
		return nil, elevate.ErrDenied
	})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() {
		_, err := openViaRelay(ctx, ttDefaultConfig(), ttStartExe("x"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("openViaRelay = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("openViaRelay still blocked 5s after cancel")
	}
}

func TestOpenViaRelayUsesTheLauncherInstalledAtCallTime(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	calls := make(chan string, 2)
	launcher := func(name string) func(context.Context, string, []string) (elevate.Proc, error) {
		return func(context.Context, string, []string) (elevate.Proc, error) {
			calls <- name
			<-release
			return nil, elevate.ErrDenied
		}
	}
	ttRelaySwapLaunch(t, launcher("A"))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openViaRelay(ctx, ttDefaultConfig(), ttStartExe("x")); !errors.Is(err, context.Canceled) {
		t.Errorf("openViaRelay = %v, want context.Canceled", err)
	}
	ttRelaySwapLaunch(t, launcher("B"))
	select {
	case got := <-calls:
		if got != "A" {
			t.Errorf("openViaRelay launched through %s, installed after it returned; want A", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("openViaRelay did not launch the helper within 5s")
	}
}

func TestOpenViaRelayTimesOutWithoutConnection(t *testing.T) {
	prev := relayConnectTimeout
	relayConnectTimeout = 50 * time.Millisecond
	t.Cleanup(func() { relayConnectTimeout = prev })
	proc := &ttRelayProc{done: make(chan struct{})}
	t.Cleanup(func() { close(proc.done) })
	ttRelaySwapLaunch(t, func(context.Context, string, []string) (elevate.Proc, error) { return proc, nil })
	_, err := openViaRelay(t.Context(), ttDefaultConfig(), ttStartExe("x"))
	if err == nil || !strings.Contains(err.Error(), "did not connect") {
		t.Errorf("openViaRelay = %v, want an error saying the helper did not connect", err)
	}
}

func TestServeHelperRejectsInvalidRequest(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	opened := false
	open := func(context.Context, netconf.Config) (*device.Device, error) {
		opened = true
		return nil, errors.New("tt")
	}
	code := make(chan int, 1)
	go func() { code <- serveHelper(b, open) }()
	writeFrame(a, netconf.Config{MTU: 1})
	var rep reply
	if err := readFrame(a, &rep); err != nil || rep.Error == "" {
		t.Errorf("reply = %+v, %v, want an error reply", rep, err)
	}
	if c := <-code; c != 1 || opened {
		t.Errorf("serveHelper = %d (opened %v), want 1 without opening", c, opened)
	}
}

func TestOpenViaRelayReconfigureHasTheHelperReconfigureItsTUN(t *testing.T) {
	fake := ttRelayNewFakeDev()
	o := &ttLiveOps{fail: map[string]bool{}}
	open := func(_ context.Context, cfg netconf.Config) (*device.Device, error) {
		return ttLiveDevice(fake, cfg, nil, o), nil
	}
	var args []string
	cfg := netconf.Config{Name: "tt0", Addresses: ttPrefixes("10.0.0.1/24"), MTU: 1500, Routes: ttPrefixes("1.0.0.0/8")}
	ttRelaySwapLaunch(t, ttRelayLaunch(open, &args))
	dev, err := openViaRelay(t.Context(), cfg, ttStartExe("/x/app.exe"))
	if err != nil {
		t.Fatalf("openViaRelay: %v", err)
	}
	defer dev.Close()
	if got, want := dev.Routes().Prefixes(), ttPrefixes("1.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
	// A Read is in progress, as Serve keeps one: the answer comes through it.
	read := make(chan []byte, 1)
	go func() {
		p, _ := ttRelayRead(t, dev)
		read <- p
	}()
	to := cfg
	to.Routes, to.MTU = ttPrefixes("9.0.0.0/8"), 1400
	if _, err := dev.Reconfigure(t.Context(), to); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}
	if want := []string{"mtu 1400", "route add 9.0.0.0/8", "route del 1.0.0.0/8"}; !slices.Equal(o.ops, want) {
		t.Errorf("helper ops = %q, want %q", o.ops, want)
	}
	if got, want := dev.Routes().Prefixes(), ttPrefixes("9.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
	if mtu, _ := dev.MTU(); mtu != 1400 {
		t.Errorf("MTU = %d, want 1400", mtu)
	}
	o.fail["route add 7.0.0.0/8"] = true
	to.Routes = ttPrefixes("7.0.0.0/8")
	if _, err := dev.Reconfigure(t.Context(), to); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("Reconfigure = %v, want the helper's failure", err)
	}
	if got, want := dev.Routes().Prefixes(), ttPrefixes("9.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes after the failure = %v, want %v", got, want)
	}
	fake.in <- []byte("ping")
	if got := <-read; string(got) != "ping" {
		t.Errorf("Read = %q, want ping", got)
	}
}
