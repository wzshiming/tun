// Package elevated opens the TUN of package tun from a process with or without administrator privileges, prompting the user for them when it has none:
// a helper, the program's own executable run as Command with the privileges, opens and configures the TUN and hands it back.
// Package tun alone never prompts, and does not link in github.com/wzshiming/elevate, which this package launches the helper with.
//
// A program that uses it dispatches the helper first thing in main:
//
//	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
//		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
//		defer stop()
//		os.Exit(elevated.Helper(ctx, os.Args[2:]))
//	}
//
// Helper takes its ctx as the Helper of github.com/wzshiming/tproxy/elevated does, so that a program dispatching both
// ends them alike.
package elevated

import (
	"context"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/helper"

	"github.com/wzshiming/tun"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/privileged/launch"
	"github.com/wzshiming/tun/internal/tunhelper"
)

// Command is the subcommand Open and Clean run the helper as; the program must dispatch os.Args[1] == Command to Helper(ctx, os.Args[2:]).
const Command = launch.Command

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = elevate.ErrDenied

// ExitError reports a helper that exited with Code before it connected back; it is elevate.ExitError.
type ExitError = elevate.ExitError

// Open is tun.Open from a process with or without administrator privileges: without them, the TUN is opened by the program's own executable run as Command with them, which launcher starts,
// as the Launch of helper.Launcher does: a nil launcher is elevate.Launch, which prompts the user for them, and elevate.Fallback(broker.Client{Path: socket}.Launch, elevate.Prompt()) asks a service that has them first.
// On Linux and macOS the helper hands the device back and holds its configuration until the Device is closed; on Windows it relays the packets of the TUN it holds.
// It returns ErrDenied when the user declines the prompt.
func Open(ctx context.Context, launcher elevate.Launcher, cfg tun.Config) (*tun.Device, error) {
	return tun.Open(privileged.WithStart(ctx, start(launcher)), cfg)
}

// Clean is tun.Clean from a process with or without administrator privileges: without them, the helper, which launcher starts as for Open, removes what is left, where there is something to remove, on Linux.
func Clean(ctx context.Context, launcher elevate.Launcher, cfg tun.Config) error {
	return tun.Clean(privileged.WithStart(ctx, start(launcher)), cfg)
}

// start launches the helper with launcher, nil being the prompt.
func start(launcher elevate.Launcher) privileged.Start {
	return launch.New(&helper.Launcher{Launch: launcher})
}

// Helper runs the helper that Open and Clean launch as Command, with args, its arguments past Command, and returns its exit code.
// It serves until the Device of Open is closed, its process dies or ctx ends, and then closes the TUN and removes its configuration, exiting 0;
// a signal ends it so only through ctx, as signal.NotifyContext makes one, since one that kills the process leaves the configuration behind.
func Helper(ctx context.Context, args []string) int {
	return tunhelper.Helper(ctx, args, launch.Dial)
}
