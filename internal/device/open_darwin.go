package device

import (
	"errors"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// createTUNName lets the kernel pick a free utun unit; cfg.Name has no say on macOS.
func createTUNName(netconf.Config) string { return "utun" }

func createPlatformTUN(name string, mtu int) (wgtun.Device, error) {
	return batched(wgtun.CreateTUN(name, mtu))
}

// batched returns dev as a batchTUN, which queues the packets of its batches, unless err says it could not be opened.
func batched(dev wgtun.Device, err error) (wgtun.Device, error) {
	if err != nil {
		return nil, err
	}
	if err := queuePackets(dev.File()); err != nil {
		dev.Close()
		return nil, err
	}
	t, err := newBatchTUN(dev)
	if err != nil {
		dev.Close()
		return nil, err
	}
	return t, nil
}

// FromFiles makes the device of the TUN of files, the first, that another process opened; utun has one queue, so it closes any other.
func FromFiles(files []*os.File) (wgtun.Device, error) {
	if len(files) == 0 {
		return nil, errors.New("no TUN descriptor")
	}
	for _, f := range files[1:] {
		f.Close()
	}
	// MTU 0 keeps the one the process that opened the TUN set; only root may change it.
	return batched(wgtun.CreateTUNFromFile(files[0], 0))
}
