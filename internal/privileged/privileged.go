// Package privileged is what package tunhelper needs of a helper launched with administrator privileges, without depending on how it is launched:
// package launch launches one with github.com/wzshiming/elevate/helper, which only package tun/elevated, and tests, link in.
package privileged

import (
	"context"
	"errors"
	"net"
	"time"
)

// Helper is a helper launched with administrator privileges that connected back; *helper.Helper of github.com/wzshiming/elevate/helper is one.
type Helper interface {
	// Conn is the connection to the helper, a *net.UnixConn.
	Conn() net.Conn
	// Done is closed once the helper exited.
	Done() <-chan struct{}
	// Stop tells the helper to stop and waits for it to exit, for timeout at most.
	Stop(timeout time.Duration) error
	// Kill closes Conn and ends the helper.
	Kill()
}

// Start launches the helper with args after where to connect, prompting for the privileges, and waits for it to connect back.
// Its errors say what failed already, as errors of package tun do, but for the error of a declined prompt and ctx.Err(), which it returns as they are.
type Start func(ctx context.Context, args []string) (Helper, error)

// Dial connects the helper back to the process that launched it, at where args begin with, and returns the rest of args, the helper's own;
// it fails with ErrUsage when args do not begin with where to connect.
type Dial func(args []string) (conn net.Conn, rest []string, err error)

// IsElevated reports whether the process already has administrator privileges; tests replace it.
var IsElevated func() bool = isElevated

// ErrUsage reports arguments of the helper that do not begin with where to connect.
var ErrUsage = errors.New("the arguments do not begin with where to connect")

// startKey is the key of the Start a context carries.
type startKey struct{}

// WithStart returns ctx carrying start: the Open and Clean of package tun given it launch a helper with start for what needs administrator privileges, unless the process has them,
// as the Open and Clean of package elevated, which give it, do. Without it they return ErrNotElevated instead.
// No package outside this module can set it.
func WithStart(ctx context.Context, start Start) context.Context {
	return context.WithValue(ctx, startKey{}, start)
}

// StartOf returns the Start ctx carries, nil when it carries none.
func StartOf(ctx context.Context) Start {
	start, _ := ctx.Value(startKey{}).(Start)
	return start
}
