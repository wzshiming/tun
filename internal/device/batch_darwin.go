package device

import (
	"errors"
	"io"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// batchSize is how many packets a batchTUN reads at once.
const batchSize = 64

// familyLen is the length of the address family in front of each packet of a utun.
const familyLen = 4

// batchTUN is a utun that reads the packets queued on it in one call of the system, recvmsg_x, where the device of wireguard takes a call for each; it writes them as that does.
type batchTUN struct {
	wgtun.Device
	conn syscall.RawConn
	// iovecs and msgs are those of a Read, which one goroutine calls at a time.
	iovecs [batchSize]unix.Iovec
	msgs   [batchSize]msghdrX
}

// msghdrX is the struct msghdr_x of recvmsg_x: a message and, once received, its length.
type msghdrX struct {
	unix.Msghdr
	len uint64
}

// newBatchTUN returns dev, a utun, as a batchTUN.
func newBatchTUN(dev wgtun.Device) (wgtun.Device, error) {
	conn, err := dev.File().SyscallConn()
	if err != nil {
		return nil, err
	}
	return &batchTUN{Device: dev, conn: conn}, nil
}

// Unwrap returns the device of wireguard.
func (t *batchTUN) Unwrap() wgtun.Device { return t.Device }

func (t *batchTUN) BatchSize() int { return batchSize }

// Read waits for a packet and reads those queued by then, up to len(bufs), each at offset, which leaves room for its family.
func (t *batchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < familyLen {
		return 0, io.ErrShortBuffer
	}
	count := min(len(bufs), len(sizes), batchSize)
	if count == 0 {
		return 0, nil
	}
	for i := range count {
		buf := bufs[i][offset-familyLen:]
		t.iovecs[i].Base = &buf[0]
		t.iovecs[i].SetLen(len(buf))
		// The kernel refuses a message whose other fields are not zero, and it sets some.
		t.msgs[i] = msghdrX{}
		t.msgs[i].Iov = &t.iovecs[i]
		t.msgs[i].Iovlen = 1
	}
	var n int
	var errno unix.Errno
	err := t.conn.Read(func(fd uintptr) bool {
		for {
			//lint:ignore SA1019 golang.org/x/sys/unix has no function for recvmsg_x.
			r, _, e := unix.Syscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&t.msgs[0])), uintptr(count), unix.MSG_DONTWAIT, 0, 0)
			if e == unix.EINTR {
				continue
			}
			n, errno = int(r), e
			return e != unix.EAGAIN
		}
	})
	if err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, errno
	}
	if n <= 0 {
		// The utun is gone.
		return 0, io.EOF
	}
	for i := range n {
		size := int(t.msgs[i].len) - familyLen
		if size < 0 {
			return i, errors.New("tun: utun packet without its address family")
		}
		sizes[i] = size
	}
	return n, nil
}
