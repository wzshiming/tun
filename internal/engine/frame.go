package engine

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/netconf"
)

// reply answers a request, a Config the helper validates and computes the routes of itself; the TUN's descriptor travels with it unless Error is set.
type reply struct {
	Name     string   `json:"name"`
	Warnings []string `json:"warnings,omitempty"`
	// Held is what the TUN holds of its configuration.
	Held  *netconf.Held `json:"held,omitempty"`
	Error string        `json:"error,omitempty"`
}

// openRequested opens the TUN conn requests, or replies with the error and returns nil.
func openRequested(conn net.Conn, open func(context.Context, netconf.Config) (*Device, error)) *Device {
	var cfg netconf.Config
	if err := frame.Read(conn, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: read request:", err)
		return nil
	}
	var dev *Device
	err := netconf.Validate(cfg)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		dev, err = open(ctx, cfg)
		cancel()
	}
	// A client that stops reading must not stall the elevated helper.
	conn.SetDeadline(time.Now().Add(helperDeadline))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		frame.Write(conn, reply{Error: err.Error()})
		return nil
	}
	return dev
}
