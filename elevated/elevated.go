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
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/privileged/launch"
	"github.com/wzshiming/tun/internal/tunhelper"
)

// Command is the subcommand Open and Clean run the helper as; the program must dispatch os.Args[1] == Command to Helper(os.Args[2:]).
const Command = launch.Command

// ErrDenied reports that the user declined the administrator prompt; it is elevate.ErrDenied.
var ErrDenied = elevate.ErrDenied

// ExitError reports a helper that exited with Code before it connected back; it is elevate.ExitError.
type ExitError = elevate.ExitError

// Opener opens and cleans TUNs as Open and Clean do, launching the helper with Launch; the zero Opener is Open and Clean.
type Opener struct {
	// Launch starts the helper with administrator privileges, as the Launch of helper.Launcher of
	// github.com/wzshiming/elevate/helper does; nil is elevate.Launch, which prompts the user for them.
	// elevate.Fallback(broker.Client{Path: socket}.Launch, elevate.Prompt()) asks a service that has them first.
	Launch func(ctx context.Context, exe string, args []string) (elevate.Proc, error)
}

// start launches the helper with o.Launch.
func (o Opener) start() privileged.Start {
	return launch.New(&helper.Launcher{Launch: o.Launch})
}

// Open is tun.Open from a process with or without administrator privileges: without them, the TUN is opened by the program's own executable run as Command with them, which Launch starts.
// On Linux and macOS the helper hands the device back and holds its configuration until the Device is closed; on Windows it relays the packets of the TUN it holds.
// It returns ErrDenied when the user declines the prompt.
func (o Opener) Open(ctx context.Context, cfg tun.Config) (*tun.Device, error) {
	return tun.Open(privileged.WithStart(ctx, o.start()), cfg)
}

// Clean is tun.Clean from a process with or without administrator privileges: without them, the helper, which Launch starts, removes what is left, where there is something to remove, on Linux.
func (o Opener) Clean(ctx context.Context, cfg tun.Config) error {
	return tun.Clean(privileged.WithStart(ctx, o.start()), cfg)
}

// Open is tun.Open from a process with or without administrator privileges: without them, the TUN is opened by the program's own executable run as Command with them, which the user is prompted for.
// On Linux and macOS the helper hands the device back and holds its configuration until the Device is closed; on Windows it relays the packets of the TUN it holds.
// It returns ErrDenied when the user declines the prompt. It is the Open of the zero Opener.
func Open(ctx context.Context, cfg tun.Config) (*tun.Device, error) {
	return Opener{}.Open(ctx, cfg)
}

// Clean is tun.Clean from a process with or without administrator privileges: without them, the helper removes what is left, prompting for them where there is something to remove, on Linux.
// It is the Clean of the zero Opener.
func Clean(ctx context.Context, cfg tun.Config) error {
	return Opener{}.Clean(ctx, cfg)
}

// Helper runs the helper that Open and Clean launch as Command, with args, its arguments past Command, and returns its exit code.
func Helper(args []string) int {
	return tunhelper.Helper(args, launch.Dial)
}
