//go:build darwin || linux

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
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
	hd := heldOf(cfg, rep.Warnings)
	if rep.Held != nil {
		hd = *rep.Held
	}
	ld := newLiveDevice(dev, hd.MTU, release)
	hc := &helperControl{conn: conn}
	return &Device{Device: ld, Interface: rep.Name, Warnings: rep.Warnings, live: newLive(cfg, hd, ld, hc.reconfigure)}, nil
}

// helperControl reconfigures the TUN a helper holds over the connection to it.
type helperControl struct {
	conn net.Conn
	// lost is the failure of an exchange that ended without the reply, after which the helper is lost for reconfiguring:
	// what it did is unknown, and its late reply would answer the next request.
	lost error
}

// reconfigure has the helper reconfigure its TUN to to, waiting for its reply until ctx ends; the live it serves makes one call at a time.
func (hc *helperControl) reconfigure(ctx context.Context, _ held, to Config) (*held, []string, error) {
	if hc.lost != nil {
		return nil, nil, fmt.Errorf("tun: tun helper lost after an earlier failure: %w", hc.lost)
	}
	conn := hc.conn
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		stop()
		conn.SetDeadline(time.Time{})
	}()
	var rep reconfigureReply
	err := frame.Write(conn, reconfigureRequest{Config: to})
	if err == nil {
		err = frame.Read(conn, &rep)
	}
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// Every deadline of conn here is ctx's, which may pass a moment before ctx says so.
			<-ctx.Done()
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		hc.lost = err
		return nil, nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	return fromReply(rep)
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
	// The device keeps what the TUN holds, which release undoes, as Reconfigure changes it.
	var l *live
	stop := follow(defaultTools(), name, func() bool {
		a4, _ := addresses(l.now.Load().config(cfg))
		return a4.IsValid()
	}, runCommand)
	release := func() error {
		stop()
		return unconfigure(l.now.Load().config(cfg), iface.Index)
	}
	ld := newLiveDevice(dev, cfg.MTU, release)
	ops := liveOpsOf(defaultTools(), name, iface.Index, cfg, runCommand)
	l = newLive(cfg, heldOf(cfg, warnings), ld, func(ctx context.Context, now held, to Config) (*held, []string, error) {
		return applyLocal(ctx, ops, cfg, now, to)
	})
	return &Device{Device: ld, Interface: name, Warnings: warnings, live: l}, nil
}
