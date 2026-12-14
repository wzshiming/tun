//go:build !linux

package stack

import (
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// vnetQueuesOf returns nil: only a Linux TUN carries virtio-net headers.
func vnetQueuesOf(wgtun.Device) []*os.File { return nil }
