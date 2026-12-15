//go:build windows

package tunhelper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// ttWinHelperSwap makes the process look unelevated and routes ttLaunch to fake; it returns the recorded launches.
func ttWinHelperSwap(t *testing.T, fake func(ctx context.Context, exe string, args []string) (elevate.Proc, error)) *[][]string {
	t.Helper()
	prevLaunch, prevIsElevated := ttLaunch, privileged.IsElevated
	t.Cleanup(func() { ttLaunch, privileged.IsElevated = prevLaunch, prevIsElevated })
	var calls [][]string
	privileged.IsElevated = func() bool { return false }
	ttLaunch = func(ctx context.Context, exe string, args []string) (elevate.Proc, error) {
		calls = append(calls, append([]string{exe}, args...))
		return fake(ctx, exe, args)
	}
	return &calls
}

func TestHelperRejectsWrongArgs(t *testing.T) {
	ln, err := connect.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, args := range [][]string{nil, {`relative\s`}, append(ln.Args(), "x")} {
		if got := ttHelper(args); got != 2 {
			t.Errorf("Helper(%q) = %d, want 2", args, got)
		}
	}
}

func TestHelperRefusesToRunUnelevated(t *testing.T) {
	prev := privileged.IsElevated
	t.Cleanup(func() { privileged.IsElevated = prev })
	privileged.IsElevated = func() bool { return false }
	ln, err := connect.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if got := ttHelper(ln.Args()); got != 2 {
		t.Errorf("Helper unelevated = %d, want 2", got)
	}
	ln.SetDeadline(time.Now().Add(100 * time.Millisecond))
	if c, err := ln.Accept(); err == nil {
		c.Close()
		t.Error("an unelevated Helper connected to the parent, want it to stop first")
	}
}

func TestOpenReturnsValidationErrorWithoutElevating(t *testing.T) {
	calls := ttWinHelperSwap(t, func(context.Context, string, []string) (elevate.Proc, error) { return nil, elevate.ErrDenied })
	cfg := ttDefaultConfig()
	cfg.MTU = 0
	if _, err := Open(t.Context(), cfg, ttStart); err == nil || !strings.Contains(err.Error(), "MTU") {
		t.Errorf("Open = %v, want the MTU validation error", err)
	}
	if len(*calls) != 0 {
		t.Errorf("elevate called %q, want no call", *calls)
	}
}

func TestOpenElevatesTestBinaryAndReturnsDenied(t *testing.T) {
	calls := ttWinHelperSwap(t, func(context.Context, string, []string) (elevate.Proc, error) { return nil, elevate.ErrDenied })
	if _, err := Open(t.Context(), ttDefaultConfig(), ttStart); !errors.Is(err, elevate.ErrDenied) {
		t.Errorf("Open = %v, want elevate.ErrDenied", err)
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("elevate called %d times, want once", len(*calls))
	}
	got := (*calls)[0]
	if len(got) < 2 || got[0] != exe || got[1] != HelperCommand {
		t.Fatalf("elevate got %q, want [%s tun-helper <where to connect>]", got, exe)
	}
	if len(got) != 3 || !filepath.IsAbs(got[2]) {
		t.Errorf("elevate got %q, want where to connect alone after tun-helper", got)
	}
}

func TestOpenRelaysThroughHelper(t *testing.T) {
	fake := ttRelayNewFakeDev()
	open := func(context.Context, netconf.Config) (*device.Device, error) {
		return &device.Device{Device: fake, Interface: "tun", Warnings: []string{"w1"}}, nil
	}
	var launched []string
	ttWinHelperSwap(t, ttRelayLaunch(open, &launched))
	dev, err := Open(t.Context(), ttDefaultConfig(), ttStart)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer dev.Close()
	if dev.Interface != "tun" || len(dev.Warnings) != 1 || dev.Warnings[0] != "w1" {
		t.Errorf("Device Interface, Warnings = %q, %q, want tun, [w1]", dev.Interface, dev.Warnings)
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
}

func TestOpenReportsHelperExitCode(t *testing.T) {
	ttWinHelperSwap(t, ttRelayExitedLaunch(&elevate.ExitError{Code: 7, Stderr: "boom"}))
	if _, err := Open(t.Context(), ttDefaultConfig(), ttStart); err == nil || !strings.Contains(err.Error(), "exited 7") {
		t.Errorf("Open = %v, want an error naming exit code 7", err)
	}
}

func TestOpenReturnsCtxErrWhileWaiting(t *testing.T) {
	prompt := make(chan struct{})
	t.Cleanup(func() { close(prompt) })
	ttWinHelperSwap(t, func(context.Context, string, []string) (elevate.Proc, error) {
		<-prompt
		return nil, elevate.ErrDenied
	})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := Open(ctx, ttDefaultConfig(), ttStart); !errors.Is(err, context.Canceled) {
		t.Errorf("Open = %v, want context.Canceled", err)
	}
}
