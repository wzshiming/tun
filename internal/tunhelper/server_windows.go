//go:build windows

package tunhelper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/wzshiming/tun/internal/device"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/tunhelper/tunpipe"
)

// HelperUsage is how the helper is run, where to connect being the Args of a connect.Listener of github.com/wzshiming/elevate/connect.
const HelperUsage = "usage: tun-helper <where to connect>"

// Helper runs the helper that Open launches elevated, with args, its arguments past HelperCommand, which it connects back with dial, and returns its exit code.
// Unless it runs elevated it fails before connecting.
func Helper(args []string, dial privileged.Dial) int {
	if !privileged.IsElevated() {
		fmt.Fprintln(os.Stderr, "tun-helper: must run elevated")
		return 2
	}
	conn, args, err := dial(args)
	if errors.Is(err, privileged.ErrUsage) {
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper:", err)
		return 1
	}
	if len(args) != 0 {
		conn.Close()
		fmt.Fprintln(os.Stderr, HelperUsage)
		return 2
	}
	return serveHelper(conn, openLocal)
}

// serveHelper is the tun-helper side of openViaRelay: it opens the requested TUN with open and relays its packets over conn until either ends.
func serveHelper(conn net.Conn, open func(context.Context, netconf.Config) (*device.Device, error)) int {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(helperDeadline))
	dev := openRequested(conn, open)
	if dev == nil {
		return 1
	}
	defer dev.Close()
	if err := writeFrame(conn, reply{Name: dev.Interface, Warnings: dev.Warnings, Held: dev.Held()}); err != nil {
		fmt.Fprintln(os.Stderr, "tun-helper: send reply:", err)
		return 1
	}
	conn.SetDeadline(time.Time{})
	tunpipe.Pump(dev, conn, func(b []byte) []byte {
		var req reconfigureRequest
		var rep reconfigureReply
		if err := json.Unmarshal(b, &req); err != nil {
			rep = reconfigureReply{Held: held(dev), Error: err.Error()}
		} else {
			rep = answerReconfigure(dev, req)
		}
		ans, _ := json.Marshal(rep)
		return ans
	})
	return 0
}
