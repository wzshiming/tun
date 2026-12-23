package tun

import (
	"context"
	"errors"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
)

// Handover is a TUN another process opened with Open and hands to this one, see NewDevice.
type Handover struct {
	// Device is the TUN as this process reads and writes it: that of DeviceFromFiles for the Files of the Device of the other process, or one that exchanges its packets with that process some other way.
	Device wgtun.Device
	// Interface and Warnings are those of the Device of the other process.
	Interface string
	Warnings  []string
	// Config is the Config of the Device of the other process: what the TUN holds.
	Config Config
	// Reconfigure has the other process change the TUN to cfg, by the Reconfigure of its Device, and returns the Config the TUN holds then and what that Reconfigure returned.
	// A nil Config leaves what the TUN holds unknown, as when the other process does not answer: the Device keeps reporting what it held before. The Device makes one call at a time. nil fails every Reconfigure.
	Reconfigure func(ctx context.Context, cfg Config) (held *Config, warnings []string, err error)
	// Release, unless nil, is called once, after the first Close of the Device closed the TUN: it has the other process close its Device, which undoes the configuration of the TUN.
	Release func() error
}

// NewDevice returns the Device of a TUN another process opened, for a program that has a process with administrator privileges open and configure it and serves its flows in one without them.
// How the other process gets its privileges, and how the two talk, is up to the program: this package never prompts for the privileges, nor launches a process.
// That process keeps its own Device open, which keeps the configuration current as the network changes, and closes it once this one is closed.
func NewDevice(h Handover) *Device {
	apply := func(ctx context.Context, _ netconf.Held, to netconf.Config) (*netconf.Held, []string, error) {
		if h.Reconfigure == nil {
			return nil, nil, errors.New("tun: the device handed over takes no other configuration")
		}
		now, warnings, err := h.Reconfigure(ctx, fromNetconf(to))
		if now == nil {
			return nil, warnings, err
		}
		held := heldOf(*now)
		return &held, warnings, err
	}
	return fromDevice(device.New(h.Device, h.Interface, h.Warnings, toNetconf(h.Config), heldOf(h.Config), h.Release, apply))
}

// heldOf returns what a TUN whose Device reports cfg as its Config holds.
func heldOf(cfg Config) netconf.Held {
	return netconf.Held{Addresses: cfg.Addresses, MTU: cfg.MTU, Installed: cfg.Routes}
}

// Files returns the descriptors of the TUN on Linux and macOS, one for each of its queues, which may be passed to another process for its DeviceFromFiles. They stay those of the Device, which closes them; elsewhere there are none.
func (d *Device) Files() []*os.File {
	return device.Files(d.Device)
}

// DeviceFromFiles returns the TUN of files, the Files of the Device of another process as this one received them, for Handover.Device. It takes them over, closing them when it fails.
// It needs no administrator privileges. It returns ErrUnsupported but on Linux and macOS.
func DeviceFromFiles(files []*os.File) (wgtun.Device, error) {
	return device.FromFiles(files)
}
