//go:build darwin || linux

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/elevate"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/peercred"
)

var createTUN = func(name string, mtu int) (wgtun.Device, error) { return wgtun.CreateTUN(name, mtu) }

// Open prompts for administrator privileges unless the process is root.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if hook.IsElevated() {
		return openLocal(ctx, cfg)
	}

	dir, err := os.MkdirTemp("", "tun-helper-")
	if err == nil && len(dir+"/s") > 100 {
		os.Remove(dir)
		dir, err = os.MkdirTemp("/tmp", "tun-")
	}
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	sock := dir + "/s"
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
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
	for _, p := range []string{exe, sock} {
		if strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 }) {
			return nil, fmt.Errorf("tun: control character in path %q", p)
		}
	}

	// Until the helper holds the TUN, ctx ending ends the launch and with it the prompt; from then on the helper outlives ctx, and the device's Close ends it.
	lctx, lcancel := context.WithCancel(context.WithoutCancel(ctx))
	stopCancel := context.AfterFunc(ctx, lcancel)
	proc, err := hook.Launch(lctx, exe, []string{HelperCommand, sock})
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

	conn, err := ln.AcceptUnix()
	ln.Close()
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

	uid, err := peercred.UID(conn)
	if err == nil && uid != 0 {
		err = fmt.Errorf("peer runs as uid %d, not root", uid)
	}
	var rep reply
	var f *os.File
	if err == nil {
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
	}
	os.RemoveAll(dir)
	var dev wgtun.Device
	if err != nil {
		if f != nil {
			f.Close()
		}
		err = fmt.Errorf("tun: tun helper: %w", err)
	} else if dev, err = deviceFromFile(f); err != nil {
		err = fmt.Errorf("tun: %w", err)
	} else if !stopCancel() {
		// ctx ended as the helper replied, and the launch with it.
		dev.Close()
		err = ctx.Err()
	}
	if err != nil {
		// The helper exits on reading EOF.
		conn.Close()
		stopCancel()
		lcancel()
		<-exited
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	release := func() error {
		// The helper holds the TUN too: closing the connection has it close its own and undo what it configured, then exit.
		conn.Close()
		timer := time.NewTimer(helperExitTimeout)
		defer timer.Stop()
		select {
		case <-exited:
		case <-timer.C:
		}
		lcancel()
		return nil
	}
	return &Device{Device: &heldDevice{Device: dev, release: release}, Interface: rep.Name, Warnings: rep.Warnings}, nil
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
