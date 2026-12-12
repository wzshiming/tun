//go:build darwin || linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/peercred"
)

var createTUN = func(name string, mtu int) (wgtun.Device, error) { return wgtun.CreateTUN(name, mtu) }

// Open opens the TUN in this process, which needs administrator privileges: it returns ErrNotElevated without them.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if !hook.IsElevated() {
		return nil, ErrNotElevated
	}
	return openLocal(ctx, cfg)
}

// OpenElevated is Open that prompts for administrator privileges unless the process is root.
func OpenElevated(ctx context.Context, cfg Config) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if hook.IsElevated() {
		return openLocal(ctx, cfg)
	}

	h, err := launchHelper(ctx)
	if err != nil {
		return nil, err
	}
	conn := h.conn
	var rep reply
	var f *os.File
	conn.SetDeadline(time.Now().Add(relayConnectTimeout))
	if err = frame.Write(conn, cfg); err == nil {
		f, err = frame.ReadFile(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err == nil && f == nil {
		err = errors.New("reply carries no TUN descriptor")
	}
	var dev wgtun.Device
	if err != nil {
		if f != nil {
			f.Close()
		}
		err = fmt.Errorf("tun: tun helper: %w", err)
	} else if dev, err = deviceFromFile(f); err != nil {
		err = fmt.Errorf("tun: %w", err)
	} else if !h.stopCancel() {
		// ctx ended as the helper replied, and the launch with it.
		dev.Close()
		err = ctx.Err()
	}
	if err != nil {
		h.abort()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	release := func() error {
		// The helper holds the TUN too: closing the connection has it close its own and undo what it configured, then exit.
		h.release()
		return nil
	}
	return &Device{Device: &heldDevice{Device: dev, release: release}, Interface: rep.Name, Warnings: rep.Warnings}, nil
}

// helper is a helper launched as root that connected back.
type helper struct {
	conn *net.UnixConn
	// exited is closed once the helper's launcher returned.
	exited <-chan struct{}
	// stopCancel stops ctx from ending the launch, and reports whether it had not yet.
	stopCancel func() bool
	lcancel    context.CancelFunc
}

// abort ends a helper that failed its caller, and waits for it: the helper exits on reading EOF.
func (h *helper) abort() {
	h.conn.Close()
	h.stopCancel()
	h.lcancel()
	<-h.exited
}

// release ends a helper that did what it was asked, giving it helperExitTimeout to undo what it holds.
func (h *helper) release() {
	h.conn.Close()
	timer := time.NewTimer(helperExitTimeout)
	defer timer.Stop()
	select {
	case <-h.exited:
	case <-timer.C:
	}
	h.stopCancel()
	h.lcancel()
}

// launchHelper launches HelperCommand as root, prompting for the privileges, with the Args of an connect.Listener and then args, and waits for it to connect back.
// Until the caller's stopCancel, ctx ending ends the launch and with it the prompt.
func launchHelper(ctx context.Context, args ...string) (*helper, error) {
	ln, err := connect.Listen()
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	if err := ln.SetDeadline(time.Now().Add(5 * time.Minute)); err != nil {
		return nil, err
	}

	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return nil, err
	}
	if strings.ContainsFunc(exe, func(r rune) bool { return r < 0x20 }) {
		return nil, fmt.Errorf("tun: control character in path %q", exe)
	}

	// The helper outlives ctx once the caller stops ctx from ending the launch, as Open does when the helper holds the TUN.
	lctx, lcancel := context.WithCancel(context.WithoutCancel(ctx))
	stopCancel := context.AfterFunc(ctx, lcancel)
	proc, err := hook.Launch(lctx, exe, slices.Concat([]string{HelperCommand}, ln.Args(), args))
	if err != nil {
		stopCancel()
		lcancel()
		return nil, err
	}
	var waitErr error
	exited := make(chan struct{})
	go func() {
		waitErr = proc.Wait()
		// No helper connects once its launcher is gone, so the accept gives up.
		ln.Close()
		close(exited)
	}()

	c, err := ln.Accept()
	ln.Close()
	conn, _ := c.(*net.UnixConn)
	if err != nil {
		stopCancel()
		lcancel()
		<-exited
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, net.ErrClosed):
			if errors.Is(waitErr, ErrDenied) {
				return nil, ErrDenied
			}
			if _, ok := errors.AsType[*elevate.ExitError](waitErr); ok {
				return nil, fmt.Errorf("tun: %w", waitErr)
			}
			if waitErr == nil {
				waitErr = errors.New("exited before connecting")
			}
			return nil, fmt.Errorf("tun: tun helper: %w", waitErr)
		}
		return nil, fmt.Errorf("tun: waiting for the tun helper: %w", err)
	}

	h := &helper{conn: conn, exited: exited, stopCancel: stopCancel, lcancel: lcancel}
	uid, err := peercred.UID(conn)
	if err == nil && uid != 0 {
		err = fmt.Errorf("peer runs as uid %d, not root", uid)
	}
	if err != nil {
		h.abort()
		return nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	return h, nil
}

// heldDevice is a TUN whose configuration something keeps, a helper or this process, until Close, which releases it once the TUN itself is closed.
type heldDevice struct {
	wgtun.Device
	once    sync.Once
	release func() error
}

func (d *heldDevice) Close() error {
	err := d.Device.Close()
	var rerr error
	d.once.Do(func() { rerr = d.release() })
	return errors.Join(err, rerr)
}

// openLocal creates and configures the TUN in this process, which must be root.
// The device keeps the configuration current as the network changes until it is closed, and then undoes what the TUN would leave behind.
func openLocal(ctx context.Context, cfg Config) (*Device, error) {
	dev, err := createTUN(createTUNName(cfg), cfg.MTU)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	var iface *net.Interface
	if err == nil {
		iface, err = net.InterfaceByName(name)
	}
	if err != nil {
		dev.Close()
		return nil, err
	}
	warnings, err := configure(ctx, defaultTools(), name, cfg, runCommand)
	if err != nil {
		dev.Close()
		if uerr := unconfigure(cfg, iface.Index); uerr != nil {
			err = errors.Join(err, uerr)
		}
		return nil, err
	}
	stop := follow(defaultTools(), name, cfg, runCommand)
	release := func() error {
		stop()
		return unconfigure(cfg, iface.Index)
	}
	return &Device{Device: &heldDevice{Device: dev, release: release}, Interface: name, Warnings: warnings}, nil
}
