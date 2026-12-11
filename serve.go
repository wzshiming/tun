package tun

import (
	"context"

	"github.com/wzshiming/netflow"

	"github.com/wzshiming/tun/stack"
)

// Options tunes Serve, see stack.Options.
type Options = stack.Options

// Serve hands each TCP connection, UDP flow and ICMP echo session that d captures to handler until ctx ends or reading d fails, and always closes d.
// It is stack.Serve of d's device, see there.
func Serve(ctx context.Context, d *Device, handler netflow.Handler, opts Options) error {
	return stack.Serve(ctx, d.Device, handler, opts)
}
