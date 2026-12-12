//go:build darwin || linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/peercred"
	"github.com/wzshiming/tun/internal/privileged"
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

// OpenElevated is Open that has the TUN opened by a helper launched with start, prompting for administrator privileges, unless the process is root.
// The helper hands the TUN back and holds its configuration until the Device is closed.
func OpenElevated(ctx context.Context, cfg Config, start privileged.Start) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if hook.IsElevated() {
		return openLocal(ctx, cfg)
	}

	h, err := start(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn, err := helperConn(h)
	if err != nil {
		h.Kill()
		return nil, fmt.Errorf("tun: tun helper: %w", err)
	}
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
	} else if ctx.Err() != nil {
		// ctx ended as the helper replied.
		dev.Close()
		err = ctx.Err()
	}
	if err != nil {
		h.Kill()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	release := func() error {
		// The helper holds the TUN too: telling it to stop has it close its own and undo what it configured, then exit.
		releaseHelper(h)
		return nil
	}
	return &Device{Device: &heldDevice{Device: dev, release: release}, Interface: rep.Name, Warnings: rep.Warnings}, nil
}

// helperConn returns the connection of h, which has to be a unix socket to a root process to pass a TUN descriptor.
func helperConn(h privileged.Helper) (*net.UnixConn, error) {
	conn, ok := h.Conn().(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("connected over %T, not a unix socket", h.Conn())
	}
	uid, err := peercred.UID(conn)
	if err == nil && uid != 0 {
		err = fmt.Errorf("peer runs as uid %d, not root", uid)
	}
	return conn, err
}

// releaseHelper ends a helper that did what it was asked, giving it helperExitTimeout to undo what it holds.
func releaseHelper(h privileged.Helper) {
	h.Stop(helperExitTimeout)
	h.Conn().Close()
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
