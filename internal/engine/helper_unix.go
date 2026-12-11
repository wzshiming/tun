//go:build darwin || linux

package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/wzshiming/elevate/connect"
	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
)

// helperClean is the argument after the socket that has the helper do what Clean does rather than open a TUN.
const helperClean = "clean"

// Helper runs the HelperCommand subcommand that Open and Clean launch as root.
func Helper(args []string) int {
	where, rest, err := connect.SplitArgs(args)
	clean := len(rest) == 1 && rest[0] == helperClean
	if err != nil || len(rest) != 0 && !clean {
		fmt.Fprintln(os.Stderr, "usage: "+HelperCommand+" <absolute unix socket path> ["+helperClean+"]")
		return 2
	}
	if !hook.IsElevated() {
		fmt.Fprintln(os.Stderr, "tun-helper: must run as root")
		return 2
	}
	// CreateTUN would write the interface name to the file this names.
	os.Unsetenv("WG_TUN_NAME_FILE")
	c, _, err := connect.Dial(context.Background(), where)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		return 1
	}
	conn := c.(*net.UnixConn)
	defer conn.Close()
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
	if err := frame.WriteFile(conn, reply{Name: dev.Interface, Warnings: dev.Warnings}, dev.File()); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	conn.SetDeadline(time.Time{})
	// Nothing here reads the packets, but the device's own goroutines block once its events go unread.
	go func() {
		for range dev.Events() {
		}
	}()
	io.Copy(io.Discard, conn)
	return 0
}

// cleanRequested removes what the TUN of the Config conn requests left behind, replies with the outcome and returns the helper's exit code.
func cleanRequested(conn net.Conn, unconfigure func(Config, int) error) int {
	var cfg Config
	if err := frame.Read(conn, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: read request:", err)
		return 1
	}
	err := Validate(cfg)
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
