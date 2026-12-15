// Package launch launches the helper of package tunhelper with github.com/wzshiming/elevate/helper.
package launch

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/wzshiming/elevate"
	"github.com/wzshiming/elevate/connect"
	"github.com/wzshiming/elevate/helper"

	"github.com/wzshiming/tun/internal/privileged"
)

// Command is the subcommand the helper runs as.
const Command = "tun-helper"

// Launch, when set, launches the helpers of a Launcher without Launch of its own in place of elevate.Launch: a seam for the end-to-end tests.
var Launch func(ctx context.Context, exe string, args []string) (elevate.Proc, error)

// New returns a privileged.Start that launches Command with l, saying what failed as an error of package tun.
func New(l *helper.Launcher) privileged.Start {
	return func(ctx context.Context, args []string) (privileged.Helper, error) {
		lc := *l
		if lc.Launch == nil {
			lc.Launch = Launch
		}
		h, err := lc.Start(ctx, Command, args)
		if err != nil {
			return nil, describe(ctx, err)
		}
		return h, nil
	}
}

// describe says what err, of helper.Launcher.Start, means for a TUN, but for elevate.ErrDenied and ctx.Err(), which it returns as they are.
func describe(ctx context.Context, err error) error {
	if errors.Is(err, elevate.ErrDenied) || ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return err
	}
	if errors.Is(err, helper.ErrExited) {
		return errors.New("tun: tun helper exited before connecting back")
	}
	if _, ok := errors.AsType[*elevate.ExitError](err); ok {
		return fmt.Errorf("tun: tun helper exited before connecting back: %w", err)
	}
	return fmt.Errorf("tun: tun helper: %w", err)
}

// Dial is the privileged.Dial of a helper that Start launched, with connect.Dial.
func Dial(args []string) (net.Conn, []string, error) {
	conn, rest, err := connect.Dial(context.Background(), args)
	if errors.Is(err, connect.ErrUsage) {
		return nil, nil, privileged.ErrUsage
	}
	return conn, rest, err
}
