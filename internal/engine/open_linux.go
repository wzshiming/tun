package engine

import (
	"os"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// createTUNName lets the kernel pick a free index for the name.
func createTUNName(cfg Config) string { return linuxName(cfg) }

func deviceFromFile(f *os.File) (wgtun.Device, error) {
	// The device wraps the descriptor number in an *os.File of its own, so it gets a duplicate that closing f leaves open.
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	f.Close()
	if err != nil {
		return nil, err
	}
	dev, _, err := wgtun.CreateUnmonitoredTUNFromFD(fd)
	return dev, err
}
