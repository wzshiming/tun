package device

import (
	"errors"
	"io"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// batchSize is how many packets a batchTUN reads at once.
const batchSize = 64

// familyLen is the length of the address family in front of each packet of a utun.
const familyLen = 4

// sysprotoControl is SYSPROTO_CONTROL of sys/sys_domain.h, the level of the options of a utun.
const sysprotoControl = 2

// utunOptMaxPendingPackets is UTUN_OPT_MAX_PENDING_PACKETS of net/if_utun.h: how many packets the utun queues for its reader before the kernel pauses the interface until they are read.
const utunOptMaxPendingPackets = 16

// maxReceiveBuffer is the receive buffer queuePackets asks for, in bytes: enough for a batch of the largest packets, or nearly, and within what macOS grants by default.
const maxReceiveBuffer = 4 << 20

// queuePackets has the utun of file queue the packets of a batch: by default it queues one, so that no read finds a second.
// A packet over the receive buffer is dropped, where one over the limit of packets waits, so the limit is what the buffer holds of the largest packets, whatever MTU the utun is given later.
func queuePackets(file *os.File) error {
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	err = conn.Control(func(fd uintptr) {
		// The kernel refuses a buffer over its limit, kern.ipc.maxsockbuf. If it refuses all, the one the socket has does too, with a shorter queue.
		for size := maxReceiveBuffer; size >= 1<<20; size /= 2 {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, size) == nil {
				break
			}
		}
		var size int
		if size, opErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF); opErr != nil {
			opErr = os.NewSyscallError("getsockopt SO_RCVBUF", opErr)
			return
		}
		opErr = os.NewSyscallError("setsockopt UTUN_OPT_MAX_PENDING_PACKETS",
			unix.SetsockoptInt(int(fd), sysprotoControl, utunOptMaxPendingPackets, pendingPackets(size)))
	})
	return errors.Join(err, opErr)
}

// pendingPackets is how many packets of any size a receive buffer of size bytes holds, up to a batch and at least the one of the default.
func pendingPackets(size int) int {
	return max(1, min(batchSize, size/(familyLen+65535)))
}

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
