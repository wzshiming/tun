//go:build !darwin && !linux

package device

import (
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Files returns none: the TUN is no descriptor another process could take.
func Files(wgtun.Device) []*os.File { return nil }

// FromFiles closes files and returns ErrUnsupported, as no process has any to hand over.
func FromFiles(files []*os.File) (wgtun.Device, error) {
	for _, f := range files {
		f.Close()
	}
	return nil, ErrUnsupported
}
