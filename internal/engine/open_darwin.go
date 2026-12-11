package engine

import (
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// createTUNName lets the kernel pick a free utun unit; cfg.Name has no say on macOS.
func createTUNName(Config) string { return "utun" }

func deviceFromFile(f *os.File) (wgtun.Device, error) {
	// MTU 0 keeps the one the helper set; only root may change it.
	return wgtun.CreateTUNFromFile(f, 0)
}
