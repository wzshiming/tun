package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/relay"
)

// relayConnectTimeout bounds the wait for the reply of the helper.
var relayConnectTimeout = 60 * time.Second

// helperExitTimeout bounds how long closing a relayed device waits for the helper to remove its adapter and exit.
var helperExitTimeout = 5 * time.Second

// helperDeadline bounds each exchange between the tun-helper and its parent.
const helperDeadline = 10 * time.Second

// openViaRelay launches the helper with start and returns a Device relaying the packets of the TUN the helper opens.
func openViaRelay(ctx context.Context, cfg Config, start privileged.Start) (*Device, error) {
	h, err := start(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn := h.Conn()

	var rep reply
	conn.SetDeadline(time.Now().Add(relayConnectTimeout))
	err = frame.Write(conn, cfg)
	if err == nil {
		err = frame.Read(conn, &rep)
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
	return &Device{Device: dev, Interface: rep.Name, Warnings: rep.Warnings}, nil
}

// serveHelper is the tun-helper side of openViaRelay: it opens the requested TUN with open and relays its packets over conn until either ends.
func serveHelper(conn net.Conn, open func(context.Context, Config) (*Device, error)) int {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(helperDeadline))
	dev := openRequested(conn, open)
	if dev == nil {
		return 1
	}
	defer dev.Close()
	if err := frame.Write(conn, reply{Name: dev.Interface, Warnings: dev.Warnings}); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	conn.SetDeadline(time.Time{})
	relay.Pump(dev, conn)
	return 0
}
