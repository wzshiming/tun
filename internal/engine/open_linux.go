package engine

import (
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// createTUNName lets the kernel pick a free index for the name.
func createTUNName(cfg netconf.Config) string { return netconf.LinuxName(cfg) }

// maxTUNQueues bounds the queues createPlatformTUN gives a TUN.
const maxTUNQueues = 8

// tunQueues is how many queues createPlatformTUN gives a TUN: one a processor, up to maxTUNQueues.
var tunQueues = func() int { return min(runtime.NumCPU(), maxTUNQueues) }

// tunFlags are those of wireguard-go's CreateTUN: the virtio-net header has the device take and give packets of up to 64 KiB with their checksums left to it.
const tunFlags = unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR

// createPlatformTUN creates the TUN as wireguard-go's CreateTUN does, but with tunQueues queues: the device reads and writes the first,
// and Queues returns the others, detached, so that the kernel sends them nothing until whoever reads them attaches them, as the stack does: the kernel then spreads the flows it sends over the queues attached.
// A kernel that gives no multi-queue TUN gets one of a queue.
func createPlatformTUN(name string, mtu int) (wgtun.Device, error) {
	queues := tunQueues()
	if queues <= 1 {
		return wgtun.CreateTUN(name, mtu)
	}
	first, err := openQueue(name, true)
	if errors.Is(err, unix.EINVAL) {
		return wgtun.CreateTUN(name, mtu)
	}
	if err != nil {
		return nil, err
	}
	dev, err := wgtun.CreateTUNFromFile(first, mtu)
	if err != nil {
		first.Close()
		return nil, err
	}
	// The name may have been a pattern the kernel picked an index for.
	if name, err = dev.Name(); err != nil {
		dev.Close()
		return nil, err
	}
	var extra []*os.File
	for range queues - 1 {
		q, err := openQueue(name, false)
		if err != nil {
			for _, q := range extra {
				q.Close()
			}
			dev.Close()
			return nil, err
		}
		extra = append(extra, q)
	}
	return &multiQueueDevice{Device: dev, queues: extra}, nil
}

// openQueue creates the multi-queue TUN name with its first queue, or adds a queue to it once it exists, detached, non-blocking for the runtime's poller.
func openQueue(name string, first bool) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err == nil {
		ifr.SetUint16(tunFlags | unix.IFF_MULTI_QUEUE)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	}
	if err == nil && !first {
		err = setQueue(fd, unix.IFF_DETACH_QUEUE)
	}
	if err == nil {
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun"), nil
}

// setQueue attaches the queue fd, or detaches it, by flags, IFF_ATTACH_QUEUE or IFF_DETACH_QUEUE.
func setQueue(fd int, flags uint16) error {
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return err
	}
	ifr.SetUint16(flags)
	return unix.IoctlIfreq(fd, unix.TUNSETQUEUE, ifr)
}

// multiQueueDevice is a TUN of more queues than its first, which Device reads and writes.
type multiQueueDevice struct {
	wgtun.Device
	queues []*os.File
}

// Queues returns the queues of the TUN past the first, detached until whoever reads them attaches them.
func (d *multiQueueDevice) Queues() []*os.File { return d.queues }

func (d *multiQueueDevice) Unwrap() wgtun.Device { return d.Device }

func (d *multiQueueDevice) Close() error {
	for _, q := range d.queues {
		q.Close()
	}
	return d.Device.Close()
}

// deviceFromFiles makes the device of the TUN whose queues files are, the first first, that a helper opened; it closes files.
func deviceFromFiles(files []*os.File) (wgtun.Device, error) {
	if len(files) == 0 {
		return nil, errors.New("no TUN descriptor")
	}
	// The device and the queues wrap the descriptor numbers in *os.File of their own, so each gets a duplicate that closing files leaves open.
	// Fd puts a descriptor in blocking mode, which the duplicate shares and setting it non-blocking undoes.
	fds := make([]int, 0, len(files))
	var err error
	for _, f := range files {
		if err == nil {
			var fd int
			if fd, err = unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0); err == nil {
				fds = append(fds, fd)
				err = unix.SetNonblock(fd, true)
			}
		}
		f.Close()
	}
	var dev wgtun.Device
	if err == nil {
		dev, _, err = wgtun.CreateUnmonitoredTUNFromFD(fds[0])
	}
	if err != nil {
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, err
	}
	if len(fds) == 1 {
		return dev, nil
	}
	queues := make([]*os.File, 0, len(fds)-1)
	for _, fd := range fds[1:] {
		queues = append(queues, os.NewFile(uintptr(fd), "/dev/net/tun"))
	}
	return &multiQueueDevice{Device: dev, queues: queues}, nil
}
