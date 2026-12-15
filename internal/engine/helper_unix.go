//go:build darwin || linux

package engine

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// helperClean is the argument after the socket that has the helper do what Clean does rather than open a TUN.
const helperClean = "clean"

// HelperUsage is how the helper is run, where to connect being the Args of a connect.Listener of github.com/wzshiming/elevate/connect.
const HelperUsage = "usage: tun-helper <where to connect> [" + helperClean + "]"

// Helper runs the helper that OpenElevated and CleanElevated launch as root, with args, its arguments past HelperCommand, which it connects back with dial, and returns its exit code.
// Unless it runs as root it fails before connecting.
func Helper(args []string, dial privileged.Dial) int {
	if !privileged.IsElevated() {
		fmt.Fprintln(os.Stderr, "tun-helper: must run as root")
		return 2
	}
	c, args, err := dial(args)
	if errors.Is(err, privileged.ErrUsage) {
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		return 1
	}
	defer c.Close()
	clean := len(args) == 1 && args[0] == helperClean
	if len(args) != 0 && !clean {
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	conn, ok := c.(*net.UnixConn)
	if !ok {
		fmt.Fprintf(os.Stderr, "tun-helper: connected over %T, not a unix socket\n", c)
		return 1
	}
	// CreateTUN would write the interface name to the file this names.
	os.Unsetenv("WG_TUN_NAME_FILE")
	conn.SetDeadline(time.Now().Add(helperDeadline))
	if clean {
		return cleanRequested(conn, unconfigure)
	}
	dev := openRequested(conn, openLocal)
	if dev == nil {
		return 1
	}
	// The helper holds the TUN, keeping its configuration as the network changes, until the parent closes the connection, as it does once it closed its own descriptor or exited;
	// closing the TUN here then removes it, and undoes what it would leave behind.
	defer func() {
		if err := dev.Close(); err != nil {
			fmt.Fprintln(os.Stderr, "tun-helper: close:", err)
		}
	}()
	if err := frame.WriteFiles(conn, reply{Name: dev.Interface, Warnings: dev.Warnings, Held: dev.heldReply()}, tunFiles(dev.Device)); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	conn.SetDeadline(time.Time{})
	// Nothing here reads the packets, but the device's own goroutines block once its events go unread.
	go func() {
		for range dev.Events() {
		}
	}()
	return serveReconfigure(conn, dev)
}

// serveReconfigure answers the reconfigureRequests of conn on dev until the parent closes it, and returns the helper's exit code.
func serveReconfigure(conn net.Conn, dev *Device) int {
	for {
		var req reconfigureRequest
		if err := frame.Read(conn, &req); err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			fmt.Fprintln(os.Stderr, "tun-helper: read request:", err)
			return 1
		}
		if err := frame.Write(conn, answerReconfigure(dev, req)); err != nil {
			fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
			return 1
		}
	}
}

// cleanRequested removes what the TUN of the Config conn requests left behind, replies with the outcome and returns the helper's exit code.
func cleanRequested(conn net.Conn, unconfigure func(netconf.Config, int) error) int {
	var cfg netconf.Config
	if err := frame.Read(conn, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: read request:", err)
		return 1
	}
	err := netconf.Validate(cfg)
	if err == nil {
		// No interface has index 0, so every TUN still up keeps its rules.
		err = unconfigure(cfg, 0)
	}
	conn.SetDeadline(time.Now().Add(helperDeadline))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		frame.Write(conn, reply{Error: err.Error()})
		return 1
	}
	if err := frame.Write(conn, reply{}); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	return 0
}

// tunFiles returns the queues of the TUN of dev, its File first, which the helper hands the parent.
func tunFiles(dev wgtun.Device) []*os.File {
	files := []*os.File{dev.File()}
	for d := dev; d != nil; {
		if q, ok := d.(interface{ Queues() []*os.File }); ok {
			return append(files, q.Queues()...)
		}
		u, ok := d.(interface{ Unwrap() wgtun.Device })
		if !ok {
			break
		}
		d = u.Unwrap()
	}
	return files
}
