package bypass

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/wzshiming/netflow/netset"
)

// PacketListener opens UDP sessions that stay off the TUN only where they have to: each session gets one socket, opened at its first datagram and bound to the interface only when that datagram's destination is captured.
// Its ListenPacket method makes it a netflow.PacketListener, as a *ListenConfig is one, for the UDP sessions a TUN consumer relays directly.
type PacketListener struct {
	capture func() netset.Prefixes
	// bound opens the sockets of sessions whose first destination is captured.
	bound *net.ListenConfig
}

// NewPacketListener returns a packet listener whose sessions bind, as NewListenConfig does, only when their first destination is in capture as it is at that datagram, and not loopback, link-local, multicast or unspecified, as NewDialer leaves those.
// Any other session opens a plain socket, so one to loopback or to a destination the TUN does not take is the full cone socket the OS gives, and works on a host without a default route.
// A session's socket is fixed at its first datagram: later datagrams to other destinations go out the same socket, bound or not, as one full cone mapping.
func NewPacketListener(capture func() netset.Prefixes) *PacketListener {
	return newPacketListener(capture, NewListenConfig(capture))
}

// NewPacketListenerOn is NewPacketListener that binds to the interface named iface, as NewListenConfigOn does.
func NewPacketListenerOn(iface string, capture func() netset.Prefixes) *PacketListener {
	return newPacketListener(capture, NewListenConfigOn(iface, capture))
}

func newPacketListener(capture func() netset.Prefixes, bound *net.ListenConfig) *PacketListener {
	return &PacketListener{capture: capture, bound: bound}
}

// ListenPacket returns a session on network "udp", "udp4" or "udp6" and the local address, whose socket is opened at its first WriteTo; for "udp" the socket takes the family of that first destination.
// Until then LocalAddr is the zero UDP address, deadlines are not kept, and ReadFrom waits for the socket or for Close.
// The socket is opened under ctx without its cancellation, since the session outlives the call; Close ends the session, opened or not.
func (l *PacketListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.UnknownNetworkError(network)}
	}
	return &packetConn{ctx: context.WithoutCancel(ctx), listener: l, network: network, address: address, opened: make(chan struct{})}, nil
}

// packetConn opens its socket at the first datagram, choosing it by that datagram's destination.
type packetConn struct {
	ctx              context.Context
	listener         *PacketListener
	network, address string

	mu     sync.Mutex
	conn   net.PacketConn
	closed bool
	// opened is closed once conn is set or the session closed.
	opened chan struct{}
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, &net.OpError{Op: "write", Net: c.network, Addr: addr, Err: net.ErrClosed}
	}
	if c.conn == nil {
		if err := c.open(addr); err != nil {
			c.mu.Unlock()
			return 0, err
		}
	}
	conn := c.conn
	c.mu.Unlock()
	return conn.WriteTo(p, addr)
}

// open listens in the session's family, or else that of destination, binding the socket when NewDialer would bind a dial to destination.
func (c *packetConn) open(destination net.Addr) error {
	network, listen := c.network, &net.ListenConfig{}
	if addrPort, err := netip.ParseAddrPort(destination.String()); err == nil {
		ip := addrPort.Addr().Unmap()
		if network == "udp" {
			network = "udp6"
			if ip.Is4() {
				network = "udp4"
			}
		}
		if _, ok := shouldBind("udp", ip.String(), c.listener.capture()); ok {
			listen = c.listener.bound
		}
	}
	conn, err := listen.ListenPacket(c.ctx, network, c.address)
	if err != nil {
		return err
	}
	c.conn = conn
	close(c.opened)
	return nil
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.opened
	c.mu.Lock()
	conn, closed := c.conn, c.closed
	c.mu.Unlock()
	if closed {
		return 0, nil, &net.OpError{Op: "read", Net: c.network, Err: net.ErrClosed}
	}
	return conn.ReadFrom(p)
}

func (c *packetConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.conn == nil {
		close(c.opened)
		return nil
	}
	return c.conn.Close()
}

func (c *packetConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return &net.UDPAddr{}
	}
	return c.conn.LocalAddr()
}

func (c *packetConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	return c.conn.SetReadDeadline(t)
}

func (c *packetConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	return c.conn.SetWriteDeadline(t)
}
