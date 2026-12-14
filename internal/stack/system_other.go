//go:build !windows

package stack

import "syscall"

// systemListenControl leaves the listener of the system TCP as it is: the TCP of the other systems tunes its receive window to the connection.
var systemListenControl func(network, address string, c syscall.RawConn) error
