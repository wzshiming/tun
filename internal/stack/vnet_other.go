//go:build !linux

package stack

import (
	"errors"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// vnetQueuesOf returns nil: only a Linux TUN carries virtio-net headers.
func vnetQueuesOf(wgtun.Device) []*os.File { return nil }

// writeParts fails: there is no queue to write to.
func writeParts(*os.File, [][]byte) error { return errors.ErrUnsupported }
