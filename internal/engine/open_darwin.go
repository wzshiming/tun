package engine

import (
	"errors"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
)

// createTUNName lets the kernel pick a free utun unit; cfg.Name has no say on macOS.
func createTUNName(netconf.Config) string { return "utun" }

func createPlatformTUN(name string, mtu int) (wgtun.Device, error) { return wgtun.CreateTUN(name, mtu) }

// deviceFromFiles makes the device of the TUN of files, the first, that a helper opened; utun has one queue, so it closes any other.
func deviceFromFiles(files []*os.File) (wgtun.Device, error) {
	if len(files) == 0 {
		return nil, errors.New("no TUN descriptor")
	}
	for _, f := range files[1:] {
		f.Close()
	}
	// MTU 0 keeps the one the helper set; only root may change it.
	return wgtun.CreateTUNFromFile(files[0], 0)
}
