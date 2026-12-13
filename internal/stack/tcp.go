package stack

import (
	"fmt"
	"net"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/wzshiming/netflow/capture"
)

// forwardTCP serves a new connection on the forwarder's own goroutine; Accept completes the handshake, Reject resets the client.
func (g *gateway) forwardTCP(r *tcp.ForwarderRequest) {
	if g.handler == nil || !g.start() {
		r.Complete(true)
		return
	}
	id := r.ID()
	g.serve(capture.NewFlow("tcp", addrPort(id.LocalAddress, id.LocalPort), addrPort(id.RemoteAddress, id.RemotePort),
		func() (net.Conn, error) {
			var wq waiter.Queue
			ep, e := r.CreateEndpoint(&wq)
			if e != nil {
				r.Complete(true)
				g.logf("%s -> tcp %s: failed to accept: %s", addrPort(id.RemoteAddress, id.RemotePort), addrPort(id.LocalAddress, id.LocalPort), e)
				return nil, fmt.Errorf("stack: accept tcp: %s", e)
			}
			r.Complete(false)
			// The probe count stays gVisor's default of 9, and neither option can fail on a TCP endpoint.
			idle, interval := tcpip.KeepaliveIdleOption(g.keepAliveIdle), tcpip.KeepaliveIntervalOption(g.keepAliveInterval)
			ep.SetSockOpt(&idle)
			ep.SetSockOpt(&interval)
			ep.SocketOptions().SetKeepAlive(true)
			return gonet.NewTCPConn(&wq, ep), nil
		},
		capture.Refuse{Reject: func() { r.Complete(true) }},
	))
}
