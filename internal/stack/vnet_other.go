//go:build !linux

package stack

import (
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// vnetFileOf returns nil: only a Linux TUN carries virtio-net headers.
func vnetFileOf(wgtun.Device) *os.File { return nil }
