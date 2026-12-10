package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/wzshiming/elevate"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
	"github.com/wzshiming/tun/internal/relay"
	"github.com/wzshiming/tun/internal/token"
)

// relayConnectTimeout bounds the wait for the helper to connect once it is launched, and then for its reply.
var relayConnectTimeout = 60 * time.Second

// helperExitTimeout bounds how long closing a relayed device waits for the helper to remove its adapter and exit.
var helperExitTimeout = 5 * time.Second

// helperTokenTimeout bounds how long a connection to the relay listener may take to present the token.
const helperTokenTimeout = 10 * time.Second

// helperDeadline bounds each exchange between the tun-helper and its parent.
const helperDeadline = 10 * time.Second

// helperAddr parses the address a tun-helper dials, which must be a loopback address and port.
func helperAddr(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("%s is not a loopback address", s)
	}
	return ap, nil
}

// openViaRelay launches exe's tun-helper and returns a Device relaying the packets of the TUN the helper opens.
// hook.Launch may block on a prompt that cannot be cancelled, so ctx ends the wait without it.
func openViaRelay(ctx context.Context, cfg Config, exe string) (*Device, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	tok, err := token.New()
	if err != nil {
		return nil, err
	}

	launch := hook.Launch
	done := make(chan struct{})
	defer close(done)
	found := make(chan net.Conn)
	// The helper sends the token first to prove this process launched it.
	go token.Accept(ln, tok, helperTokenTimeout, found, done)

	launched := make(chan error, 1)
	exited := make(chan error, 1)
	go func() {
		// Wait must report the helper's real exit, which Close waits for, so the launch outlives ctx.
		proc, err := launch(context.WithoutCancel(ctx), exe, []string{HelperCommand, ln.Addr().String(), tok})
		launched <- err
		if err != nil {
			return
		}
		err = proc.Wait()
		code := 0
		if ee, ok := errors.AsType[*elevate.ExitError](err); ok {
			code, err = ee.Code, nil
		}
		if err == nil {
			err = fmt.Errorf("tun: tun helper exited with code %d before connecting", code)
		}
		exited <- err
	}()

	var conn net.Conn
	var timeout <-chan time.Time
	for conn == nil {
		select {
		case conn = <-found:
		case err := <-launched:
			if err != nil {
				return nil, err
			}
			timeout = time.After(relayConnectTimeout)
		case err := <-exited:
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeout:
			return nil, fmt.Errorf("tun: tun helper did not connect within %v", relayConnectTimeout)
		}
	}
	ln.Close()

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
		conn.Close()
		return nil, fmt.Errorf("tun: tun helper: %w", err)
	}
	conn.SetDeadline(time.Time{})
	dev := relay.New(conn, rep.Name, cfg.MTU)
	dev.Exited, dev.ExitTimeout = exited, helperExitTimeout
	return &Device{Device: dev, Interface: rep.Name, Warnings: rep.Warnings}, nil
}

// serveHelper is the tun-helper side of openViaRelay: it opens the requested TUN with open and relays its packets over conn until either ends.
func serveHelper(conn net.Conn, tok string, open func(context.Context, Config) (*Device, error)) int {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(helperDeadline))
	if _, err := io.WriteString(conn, tok); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send token:", err)
		return 1
	}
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
