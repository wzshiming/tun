// Package elevated opens the TUN of package tun from a process with or without administrator privileges, prompting the user for them when it has none:
// a helper, the program's own executable run as Command with the privileges, opens and configures the TUN and hands it back.
// Package tun alone never prompts, and does not link in github.com/wzshiming/elevate, which this package launches the helper with.
//
// A program that uses it dispatches the helper first thing in main:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
//		os.Exit(elevated.Helper(os.Args[2:]))
//	}
package elevated

import (
	"context"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/helper"

	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged/launch"
	"github.com/wzshiming/tun/internal/tunhelper"
)

// Command is the subcommand Open and Clean run the helper as; the program must dispatch os.Args[1] == Command to Helper(os.Args[2:]).
const Command = launch.Command

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = elevate.ErrDenied

// ExitError reports a helper that exited with Code before it connected back; it is elevate.ExitError.
type ExitError = elevate.ExitError

// start launches the helper with elevate.
var start = launch.New(&helper.Launcher{})

// Open is tun.Open from a process with or without administrator privileges: without them, the TUN is opened by the program's own executable run as Command with them, which the user is prompted for.
// On Linux and macOS the helper hands the device back and holds its configuration until the Device is closed; on Windows it relays the packets of the TUN it holds.
// It returns ErrDenied when the user declines the prompt.
func Open(ctx context.Context, cfg tun.Config) (*tun.Device, error) {
	d, err := tunhelper.Open(ctx, engineConfig(cfg), start)
	if err != nil {
		return nil, err
	}
	return device.Public(d).(*tun.Device), nil
}

// Clean is tun.Clean from a process with or without administrator privileges: without them, the helper removes what is left, prompting for them where there is something to remove, on Linux.
func Clean(ctx context.Context, cfg tun.Config) error {
	return tunhelper.Clean(ctx, engineConfig(cfg), start)
}

// Helper runs the helper that Open and Clean launch as Command, with args, its arguments past Command, and returns its exit code.
func Helper(args []string) int {
	return tunhelper.Helper(args, launch.Dial)
}

// engineConfig returns cfg as package netconf takes it, as the toNetconf of tun does; the tests hold the two to the same JSON.
func engineConfig(cfg tun.Config) netconf.Config {
	return netconf.Config{
		Name: cfg.Name, Addresses: cfg.Addresses, MTU: cfg.MTU, Routes: cfg.Routes,
		Linux: netconf.LinuxConfig(cfg.Linux), Windows: netconf.WindowsConfig(cfg.Windows),
	}
}
