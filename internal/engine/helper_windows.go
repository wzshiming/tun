//go:build windows

package engine

import (
	"context"
	"fmt"
	"os"

	"github.com/wzshiming/elevate/connect"
	"github.com/wzshiming/tun/internal/hook"
)

// Helper runs the HelperCommand subcommand that Open launches elevated.
func Helper(args []string) int {
	where, rest, err := connect.SplitArgs(args)
	if err != nil || len(rest) != 0 {
		fmt.Fprintln(os.Stderr, "usage: "+HelperCommand+" <where the tun that runs it listens>")
		return 2
	}
	if !hook.IsElevated() {
		fmt.Fprintln(os.Stderr, "tun-helper: must run elevated")
		return 2
	}
	conn, _, err := connect.Dial(context.Background(), where)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		return 1
	}
	return serveHelper(conn, openLocal)
}
