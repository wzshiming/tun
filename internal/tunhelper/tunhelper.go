// Package tunhelper is the helper that opens a TUN with administrator privileges for a process without them, and both ends of the connection to it:
// Open and Clean launch it, prompting for the privileges, unless the process has them, and Helper runs it, the program's own executable run as launch.Command.
// On Linux and macOS the helper hands back the descriptor of the TUN it opened, over a unix socket, and on Windows it relays its packets with package tunpipe;
// either way it holds the configuration of the TUN, which Reconfigure has it change, until the process closes the device.
package tunhelper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
)

// relayConnectTimeout bounds the wait for the reply of the helper.
var relayConnectTimeout = 60 * time.Second

// helperExitTimeout bounds how long closing a relayed device waits for the helper to remove its adapter and exit.
var helperExitTimeout = 5 * time.Second

// helperDeadline bounds each exchange between the tun-helper and its parent.
const helperDeadline = 10 * time.Second

// reply answers a request, a Config the helper validates and computes the routes of itself; the TUN's descriptor travels with it unless Error is set.
type reply struct {
	Name     string   `json:"name"`
	Warnings []string `json:"warnings,omitempty"`
	// Held is what the TUN holds of its configuration.
	Held  *netconf.Held `json:"held,omitempty"`
	Error string        `json:"error,omitempty"`
}

// openRequested opens the TUN conn requests, within ctx, or replies with the error and returns nil.
func openRequested(ctx context.Context, conn net.Conn, open func(context.Context, netconf.Config) (*device.Device, error)) *device.Device {
	var cfg netconf.Config
	if err := readFrame(conn, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: read request:", err)
		return nil
	}
	var dev *device.Device
	err := netconf.Validate(cfg)
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		dev, err = open(ctx, cfg)
		cancel()
	}
	// A client that stops reading must not stall the elevated helper.
	conn.SetDeadline(time.Now().Add(helperDeadline))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		writeFrame(conn, reply{Error: err.Error()})
		return nil
	}
	return dev
}

// reconfigureRequest asks a helper to Reconfigure the TUN it holds.
type reconfigureRequest struct {
	Config netconf.Config `json:"config"`
}

// reconfigureReply is a helper's answer to a reconfigureRequest: what the TUN holds then, and the outcome of Reconfigure.
type reconfigureReply struct {
	Held     netconf.Held `json:"held"`
	Warnings []string     `json:"warnings,omitempty"`
	Error    string       `json:"error,omitempty"`
}

// answerReconfigure carries out req on dev and returns the reply.
func answerReconfigure(dev *device.Device, req reconfigureRequest) reconfigureReply {
	ctx, cancel := context.WithTimeout(context.Background(), helperDeadline)
	defer cancel()
	warnings, err := dev.Reconfigure(ctx, req.Config)
	rep := reconfigureReply{Held: held(dev), Warnings: warnings}
	if err != nil {
		rep.Error = err.Error()
	}
	return rep
}

// fromReply returns what rep says of a Reconfigure a helper carried out.
func fromReply(rep reconfigureReply) (*netconf.Held, []string, error) {
	if rep.Error != "" {
		return &rep.Held, rep.Warnings, errors.New(rep.Error)
	}
	return &rep.Held, rep.Warnings, nil
}

// held returns what the TUN of dev holds, nothing for a device that does not know.
func held(dev *device.Device) netconf.Held {
	if h := dev.Held(); h != nil {
		return *h
	}
	return netconf.Held{}
}
