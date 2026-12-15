// Package engine is the TUN of package tun: it opens and configures the device, obtaining it from a privileged helper when the process is not root and the caller gives one, and removes what a run left behind.
package engine

import (
	"errors"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// Device is tun.Device, which it converts to, see there.
type Device struct {
	wgtun.Device
	Interface string
	Warnings  []string

	live *live
}

// Unwrap returns the device Device wraps, which the stack looks through for the queues of a multi-queue TUN.
func (d *Device) Unwrap() wgtun.Device { return d.Device }

// ErrNotElevated is the error of Open and Clean in a process without administrator privileges, which they need and do not prompt for; OpenElevated and CleanElevated prompt.
var ErrNotElevated = errors.New("tun: configuring the TUN needs administrator privileges; run as root/administrator, or use package github.com/wzshiming/tun/elevated, which prompts for them")

// ErrUnsupported reports a platform without TUN support.
var ErrUnsupported = errors.ErrUnsupported
