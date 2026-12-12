// Package elevated opens the TUN of package tun from a process without administrator privileges, prompting the user for them:
// a helper, the program's own executable run as HelperCommand with the privileges, opens and configures the TUN and hands it back.
//
// A program that uses it dispatches the helper first thing in main:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.HelperCommand {
//		os.Exit(elevated.Helper(os.Args[2:]))
//	}
package elevated

import (
	"context"

	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/internal/engine"
)

// HelperCommand is the subcommand Open and Clean run the helper as; the program must dispatch os.Args[1] == HelperCommand to Helper(os.Args[2:]).
const HelperCommand = engine.HelperCommand

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = engine.ErrDenied

// Open is tun.Open from a process with or without administrator privileges: without them, the TUN is opened by the program's own executable run as HelperCommand with them, which the user is prompted for.
// On Linux and macOS the helper hands the device back and holds its configuration until the Device is closed; on Windows it relays the packets of the TUN it holds.
func Open(ctx context.Context, cfg tun.Config) (*tun.Device, error) {
	d, err := engine.OpenElevated(ctx, engine.Config(cfg))
	if err != nil {
		return nil, err
	}
	return &tun.Device{Device: d.Device, Interface: d.Interface, Warnings: d.Warnings}, nil
}

// Clean is tun.Clean from a process with or without administrator privileges: without them, the helper removes what is left, prompting for them where there is something to remove, on Linux.
func Clean(ctx context.Context, cfg tun.Config) error {
	return engine.CleanElevated(ctx, engine.Config(cfg))
}

// Helper runs the HelperCommand subcommand that Open and Clean launch with administrator privileges, and returns its exit code.
func Helper(args []string) int {
	return engine.Helper(args)
}
