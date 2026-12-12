package engine

import (
	"context"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
	"github.com/wzshiming/elevate/helper"

	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/privileged/launch"
)

// HelperCommand is the subcommand the helper runs as.
const HelperCommand = launch.Command

// ttLaunch stands in for elevate.Launch in the helpers ttStart launches; nil fails every launch.
var ttLaunch func(ctx context.Context, exe string, args []string) (elevate.Proc, error)

// ttStartExe returns a privileged.Start that launches exe through ttLaunch, as installed when it is called, with the Start of package tun/elevated.
func ttStartExe(exe string) privileged.Start {
	return func(ctx context.Context, args []string) (privileged.Helper, error) {
		return launch.New(&helper.Launcher{Executable: exe, Launch: ttLaunch, ConnectTimeout: relayConnectTimeout})(ctx, args)
	}
}

// ttStart is ttStartExe of a fixed executable.
var ttStart = ttStartExe("/x/app")

// ttHelper runs Helper as package tun/elevated does, on its arguments past HelperCommand.
func ttHelper(args []string) int {
	conn, rest, err := connect.Dial(context.Background(), args)
	if err != nil {
		return 2
	}
	return Helper(conn, rest)
}
