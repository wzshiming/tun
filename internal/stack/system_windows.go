package stack

import "syscall"

// systemReceiveBuffer is the receive buffer of the connections the system TCP accepts, which they take from its listener.
// Windows' receive window auto-tuning holds the window these connections advertise through the device at 128 or 256 KiB,
// and a connection over the device moves no more than that window in a round trip: a single upload ran at ~55 or ~125 MB/s, at whichever the window settled on.
// A receive buffer set on the socket turns auto-tuning off for it; 1 MiB carries what the device does, where 4 MiB only queued more.
const systemReceiveBuffer = 1 << 20

// systemListenControl sets systemReceiveBuffer on the listener of the system TCP.
func systemListenControl(_, _ string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, systemReceiveBuffer)
	}); cerr != nil {
		return cerr
	}
	return err
}
