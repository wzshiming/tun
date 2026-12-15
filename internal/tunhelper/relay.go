package tunhelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/relay"
)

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
	dev := relay.New(conn, rep.Name, cfg.MTU)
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
func relayReconfigure(ctx context.Context, dev *relay.Device, to netconf.Config) (*netconf.Held, []string, error) {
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

// serveHelper is the tun-helper side of openViaRelay: it opens the requested TUN with open and relays its packets over conn until either ends.
func serveHelper(conn net.Conn, open func(context.Context, netconf.Config) (*device.Device, error)) int {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(helperDeadline))
	dev := openRequested(conn, open)
	if dev == nil {
		return 1
	}
	defer dev.Close()
	if err := writeFrame(conn, reply{Name: dev.Interface, Warnings: dev.Warnings, Held: dev.Held()}); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	conn.SetDeadline(time.Time{})
	relay.Pump(dev, conn, func(b []byte) []byte {
		var req reconfigureRequest
		var rep reconfigureReply
		if err := json.Unmarshal(b, &req); err != nil {
			rep = reconfigureReply{Held: held(dev), Error: err.Error()}
		} else {
			rep = answerReconfigure(dev, req)
		}
		ans, _ := json.Marshal(rep)
		return ans
	})
	return 0
}
