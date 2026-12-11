// Package udp relays the datagrams of a UDP session to their targets and the replies back to the client.
// Mount its Handler on a flow.Mux for the "udp" network, e.g. m.Handle("udp", "", &udp.Handler{Dialer: d, ListenConfig: lc}); the package registers nothing itself.
package udp

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/tun/flow"
	"github.com/wzshiming/tun/internal/idle"
)

var _ flow.Handler = (*Handler)(nil)

// Handler serves a UDP session by relaying its datagrams to their targets and the replies back to the client; it rejects other flows.
type Handler struct {
	// Dialer dials a "udp" conn per target when ListenConfig is nil.
	Dialer flow.Dialer
	// ListenConfig, when set, relays a session full cone: through one socket from its ListenPacket, to every target, delivering datagrams from any source.
	ListenConfig flow.ListenConfig
	// Idle ends a session after this long without datagrams either way to any target, and drops a target dialled through Dialer after this long without datagrams either way to it; 0 means 60s.
	Idle time.Duration
	// QueueLen is how many datagrams a target dialled through Dialer holds while it dials or sends; more are dropped. 0 means 64.
	QueueLen int
	// MaxTargets is how many targets a session relayed through Dialer may hold at once; a datagram to one more drops the target whose last datagram, either way, is the oldest.
	// 0 means 256, a negative value no limit.
	MaxTargets int
}

// ServeFlow accepts a UDP session and relays it until it idles, its conn fails or ctx ends, and then closes the session and every dialled conn or socket.
// With ListenConfig set, it listens on one "udp4" or "udp6" socket, by the client's family, which sends the session's datagrams to their targets and returns every datagram it receives from its source; a failed listen ends the session.
// Without ListenConfig, each target it sends to gets its own dialled conn, its datagrams relayed one for one and the replies sent back from that target; a failed dial or conn drops that target's datagrams until the next one dials again.
// A session holds at most MaxTargets such targets, dropping the idlest for one more, and drops a target idle for Idle; a dropped target's conn is closed, a dial of it still under way has its ctx ended, and its next datagram dials again.
// It uses such a dialled conn as a datagram conn: one Write per datagram, each Read taken as one reply into a buffer that holds any datagram, 65535 bytes, and Close; it calls no other method.
func (h *Handler) ServeFlow(ctx context.Context, f flow.Flow) {
	if f.Network() != "udp" {
		f.Reject()
		return
	}
	conn, err := f.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	ctx = flow.WithClientAddr(ctx, net.UDPAddrFromAddrPort(f.Client()))
	if h.ListenConfig != nil {
		h.serveCone(ctx, conn, f.Client())
		return
	}
	relaySession(ctx, conn, h.idle(), h.queueLen(), h.maxTargets(), func(ctx context.Context, target string) (net.Conn, error) {
		return h.Dialer.DialContext(ctx, "udp", target)
	})
}

func (h *Handler) idle() time.Duration {
	return cmp.Or(h.Idle, 60*time.Second)
}

func (h *Handler) queueLen() int {
	if h.QueueLen > 0 {
		return h.QueueLen
	}
	return relayQueueLen
}

func (h *Handler) maxTargets() int {
	return cmp.Or(h.MaxTargets, relayMaxTargets)
}

// serveCone relays conn, the session of client, through one socket from h.ListenConfig until conn or the socket fails, ctx ends or the session idles.
func (h *Handler) serveCone(ctx context.Context, conn net.Conn, client netip.AddrPort) {
	session, ok := conn.(net.PacketConn)
	if !ok {
		return
	}
	network := "udp6"
	if client.Addr().Unmap().Is4() {
		network = "udp4"
	}
	remote, err := h.ListenConfig.ListenPacket(ctx, network, ":0")
	if err != nil {
		return
	}
	end := sync.OnceFunc(func() {
		conn.Close()
		remote.Close()
	})
	stop := context.AfterFunc(ctx, end)
	defer stop()
	touch, stopIdle := idle.After(h.idle(), end)
	defer stopIdle()
	var replies sync.WaitGroup
	replies.Go(func() {
		defer end()
		relayPackets(remote, session, touch)
	})
	relayPackets(session, remote, touch)
	end()
	replies.Wait()
}

// relayPackets writes every datagram read from src to dst, addressed as src reported it, until src fails or dst is closed; a datagram dst refuses is dropped.
func relayPackets(src, dst net.PacketConn, touch func()) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := src.ReadFrom(buf)
		if err != nil {
			return
		}
		if _, err := dst.WriteTo(buf[:n], addr); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		touch()
	}
}

// relayQueueLen is the default of Handler.QueueLen.
const relayQueueLen = 64

// relayMaxTargets is the default of Handler.MaxTargets.
const relayMaxTargets = 256

// relaySession sends each datagram of conn, a UDP session's, to the remote dial opened for its target on the target's first datagram, and each remote's replies back from its target, until conn fails, ctx ends or idleFor passes without a datagram either way; it then closes conn and every remote.
// Each target dials and sends on its own goroutine, so a slow one delays no other; a remote failing to dial, send or receive is dropped alone, and its target's next datagram dials again.
// A target holds queueLen datagrams while it dials or sends; more are dropped.
// A target is dropped as well once idleFor passes without a datagram either way to it, and, when the session holds maxTargets and a datagram arrives for one more, if its last datagram is the oldest; a negative maxTargets is no limit.
// dial's ctx ends once its target is dropped.
func relaySession(ctx context.Context, conn net.Conn, idleFor time.Duration, queueLen, maxTargets int, dial func(ctx context.Context, target string) (net.Conn, error)) {
	pc, ok := conn.(net.PacketConn)
	if !ok {
		return
	}
	s := &sessionRelay{ctx: ctx, conn: pc, dial: dial, idleFor: idleFor, queueLen: queueLen, maxTargets: maxTargets, targets: make(map[netip.AddrPort]*sessionTarget)}
	stop := context.AfterFunc(ctx, s.end)
	defer stop()
	touch, stopIdle := idle.After(idleFor, s.end)
	defer stopIdle()
	s.touch = touch
	s.relayQueries()
	s.end()
	s.workers.Wait()
}

type sessionRelay struct {
	// ctx is the session's; each target's derives from it.
	ctx   context.Context
	conn  net.PacketConn
	dial  func(ctx context.Context, target string) (net.Conn, error)
	touch func()
	// idleFor is how long a target may go without a datagram either way.
	idleFor time.Duration
	// queueLen is how many datagrams each target holds.
	queueLen int
	// maxTargets is how many targets may be live at once; negative means no limit.
	maxTargets int
	// clock ticks at each datagram relayed either way.
	clock atomic.Uint64

	mu      sync.Mutex
	ended   bool
	targets map[netip.AddrPort]*sessionTarget
	workers sync.WaitGroup
}

// sessionTarget is one target of a session: the datagrams queued for it and, once dialled, its remote.
type sessionTarget struct {
	queue chan []byte
	// ctx ends when the target is dropped; remote and closed are guarded by sessionRelay.mu.
	ctx    context.Context
	cancel context.CancelFunc
	remote net.Conn
	closed bool
	// active is the tick of the session's clock at the target's last datagram, either way.
	active atomic.Uint64
	// touchIdle restarts the time the target may idle, and stopIdle ends it.
	touchIdle func()
	stopIdle  func() bool
}

func (s *sessionRelay) relayQueries() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		tg := s.target(udpAddr.AddrPort())
		if tg == nil {
			return
		}
		select {
		case tg.queue <- bytes.Clone(buf[:n]):
		default:
		}
	}
}

// target returns the session's target at addr, starting it if new; nil once the session ended.
// A new target beyond maxTargets first drops the one whose last datagram is the oldest. Finding it looks at every target, which only a target beyond the limit pays for.
func (s *sessionRelay) target(addr netip.AddrPort) *sessionTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return nil
	}
	if tg, ok := s.targets[addr]; ok {
		tg.active.Store(s.clock.Add(1))
		return tg
	}
	if s.maxTargets > 0 && len(s.targets) >= s.maxTargets {
		var (
			idlest  netip.AddrPort
			evicted *sessionTarget
		)
		for a, tg := range s.targets {
			if evicted == nil || tg.active.Load() < evicted.active.Load() {
				idlest, evicted = a, tg
			}
		}
		delete(s.targets, idlest)
		evicted.close()
	}
	ctx, cancel := context.WithCancel(s.ctx)
	tg := &sessionTarget{queue: make(chan []byte, s.queueLen), ctx: ctx, cancel: cancel}
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle, tg.stopIdle = idle.After(s.idleFor, func() { s.drop(addr, tg) })
	s.targets[addr] = tg
	s.workers.Go(func() { s.relayTarget(addr, tg) })
	return tg
}

// relayTarget dials tg's remote and sends it tg's queued datagrams until tg is dropped.
func (s *sessionRelay) relayTarget(addr netip.AddrPort, tg *sessionTarget) {
	remote, err := s.dial(tg.ctx, addr.String())
	if err != nil {
		s.drop(addr, tg)
		return
	}
	if !s.attach(tg, remote) {
		remote.Close()
		return
	}
	s.workers.Go(func() { s.relayReplies(addr, tg, remote) })
	for {
		select {
		case datagram := <-tg.queue:
			if _, err := remote.Write(datagram); err != nil {
				s.drop(addr, tg)
				return
			}
			s.touched(tg)
		case <-tg.ctx.Done():
			return
		}
	}
}

// attach gives tg its remote, unless tg was dropped meanwhile.
func (s *sessionRelay) attach(tg *sessionTarget, remote net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tg.closed {
		return false
	}
	tg.remote = remote
	return true
}

func (s *sessionRelay) relayReplies(addr netip.AddrPort, tg *sessionTarget, remote net.Conn) {
	defer s.drop(addr, tg)
	src := net.UDPAddrFromAddrPort(addr)
	buf := make([]byte, 65535)
	for {
		n, err := remote.Read(buf)
		if err != nil {
			return
		}
		if _, err := s.conn.WriteTo(buf[:n], src); err != nil {
			return
		}
		s.touched(tg)
	}
}

// touched marks a datagram relayed to or from tg: tg is now the session's target most recently active, as it is at each datagram arriving for it, and it and the session idle anew.
func (s *sessionRelay) touched(tg *sessionTarget) {
	tg.active.Store(s.clock.Add(1))
	tg.touchIdle()
	s.touch()
}

func (s *sessionRelay) drop(addr netip.AddrPort, tg *sessionTarget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.targets[addr] == tg {
		delete(s.targets, addr)
	}
	tg.close()
}

// close stops tg, ending the ctx of its dial, and closes its remote; the caller holds sessionRelay.mu.
func (tg *sessionTarget) close() {
	if tg.closed {
		return
	}
	tg.closed = true
	tg.stopIdle()
	tg.cancel()
	if tg.remote != nil {
		tg.remote.Close()
	}
}

func (s *sessionRelay) end() {
	s.conn.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	for _, tg := range s.targets {
		tg.close()
	}
	s.targets = nil
}
