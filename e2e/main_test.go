package e2e

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"testing"

	"github.com/wzshiming/tun/elevated"
)

// TestMain runs the helper when Open launches this binary as one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == elevated.Command {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		code := elevated.Helper(ctx, os.Args[2:])
		stop()
		os.Exit(code)
	}
	os.Exit(m.Run())
}
