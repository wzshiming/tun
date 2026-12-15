//go:build windows

package tunhelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/tunhelper/tunpipe"
)

// openByHelper is Open of a process that is not elevated: the helper, launched through UAC, relays the packets of the TUN it holds until the Device is closed.
func openByHelper(ctx context.Context, cfg netconf.Config, start privileged.Start) (*device.Device, error) {
	return openViaRelay(ctx, cfg, start)
}

// openViaRelay launches the helper with start and returns a Device relaying the packets of the TUN the helper opens.
func openViaRelay(ctx context.Context, cfg netconf.Config, start privileged.Start) (*device.Device, error) {
	h, err := start(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn := h.Conn()

	var rep reply
	conn.SetDeadline(time.Now().Add(relayConnectTimeout))
	err = writeFrame(conn, cfg)
	if err == nil {
		err = readFrame(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err != nil {
		h.Kill()
		return nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	conn.SetDeadline(time.Time{})
	dev := tunpipe.New(conn, rep.Name, cfg.MTU)
	dev.Exited, dev.ExitTimeout = h.Done(), helperExitTimeout
	hd := netconf.HeldOf(cfg, rep.Warnings)
	if rep.Held != nil {
		hd = *rep.Held
	}
	return device.New(dev, rep.Name, rep.Warnings, cfg, hd, nil, func(ctx context.Context, _ netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		return relayReconfigure(ctx, dev, to)
	}), nil
}

// relayReconfigure has the helper at the other end of dev reconfigure its TUN to to.
func relayReconfigure(ctx context.Context, dev *tunpipe.Device, to netconf.Config) (*netconf.Held, []string, error) {
	req, err := json.Marshal(reconfigureRequest{Config: to})
	if err != nil {
		return nil, nil, err
	}
	ans, err := dev.Control(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	var rep reconfigureReply
	if err := json.Unmarshal(ans, &rep); err != nil {
		return nil, nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	return fromReply(rep)
}
