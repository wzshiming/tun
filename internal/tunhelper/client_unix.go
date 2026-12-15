//go:build darwin || linux

package tunhelper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// openByHelper is Open of a process without administrator privileges: the helper hands the TUN back and holds its configuration until the Device is closed.
func openByHelper(ctx context.Context, cfg netconf.Config, start privileged.Start) (*device.Device, error) {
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
	var files []*os.File
	conn.SetDeadline(time.Now().Add(relayConnectTimeout))
	if err = writeFrame(conn, cfg); err == nil {
		files, err = readFiles(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err == nil && len(files) == 0 {
		err = errors.New("reply carries no TUN descriptor")
	}
	var dev wgtun.Device
	if err != nil {
		for _, f := range files {
			f.Close()
		}
		err = fmt.Errorf("tun: tun helper: %w", err)
	} else if dev, err = device.FromFiles(files); err != nil {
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
	hd := netconf.HeldOf(cfg, rep.Warnings)
	if rep.Held != nil {
		hd = *rep.Held
	}
	hc := &helperControl{conn: conn}
	return device.New(dev, rep.Name, rep.Warnings, cfg, hd, release, hc.reconfigure), nil
}

// helperControl reconfigures the TUN a helper holds over the connection to it.
type helperControl struct {
	conn net.Conn
	// lost is the failure of an exchange that ended without the reply, after which the helper is lost for reconfiguring:
	// what it did is unknown, and its late reply would answer the next request.
	lost error
}

// reconfigure has the helper reconfigure its TUN to to, waiting for its reply until ctx ends; the live it serves makes one call at a time.
func (hc *helperControl) reconfigure(ctx context.Context, _ netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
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
	err := writeFrame(conn, reconfigureRequest{Config: to})
	if err == nil {
		err = readFrame(conn, &rep)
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
	uid, err := peerUID(conn)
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
