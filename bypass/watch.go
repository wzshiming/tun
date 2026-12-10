package bypass

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// routeEvents is a subscription to the OS's route and interface change events.
type routeEvents interface {
	// wait blocks until the next event, or a burst of them, arrives; an error ends the subscription for good.
	wait() error
}

// changeSource tells the default-route cache when its entries may be stale.
type changeSource interface {
	// generation returns a number that grows with each route or interface change, and whether changes are being watched at all.
	generation() (gen uint64, watching bool)
}

// hub shares one subscription to the OS's route events, opened on first use, among the caches and every Watch.
type hub struct {
	open func() (routeEvents, error)

	once     sync.Once
	err      error
	gen      atomic.Uint64
	watching atomic.Bool

	mu     sync.Mutex
	subs   map[chan struct{}]struct{}
	failed chan struct{}
}

func newHub(open func() (routeEvents, error)) *hub {
	return &hub{open: open, subs: map[chan struct{}]struct{}{}, failed: make(chan struct{})}
}

// events is the process's hub; nil openRouteEvents, on a platform without route events, leaves it never watching.
var events = newHub(openRouteEvents)

// start opens the subscription unless done already, returning why it could not be opened or why it failed since.
func (h *hub) start() error {
	h.once.Do(func() {
		if h.open == nil {
			h.err = errors.ErrUnsupported
			close(h.failed)
			return
		}
		ev, err := h.open()
		if err != nil {
			h.err = fmt.Errorf("bypass: watching route changes: %w", err)
			close(h.failed)
			return
		}
		h.watching.Store(true)
		go h.run(ev)
	})
	select {
	case <-h.failed:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.err
	default:
		return nil
	}
}

func (h *hub) run(ev routeEvents) {
	for {
		if err := ev.wait(); err != nil {
			h.mu.Lock()
			h.err = fmt.Errorf("bypass: watching route changes: %w", err)
			h.mu.Unlock()
			// Without events the caches fall back to the short TTL, so what they hold now is no longer trusted for long.
			h.watching.Store(false)
			h.gen.Add(1)
			close(h.failed)
			return
		}
		h.notify()
	}
}

// notify records a change and wakes every Watch; a Watch already woken stays so, one wake standing for many events.
func (h *hub) notify() {
	h.gen.Add(1)
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- struct{}{}:
		default:
		}
	}
}

func (h *hub) generation() (uint64, bool) {
	return h.gen.Load(), h.watching.Load()
}

func (h *hub) subscribe() chan struct{} {
	c := make(chan struct{}, 1)
	h.mu.Lock()
	h.subs[c] = struct{}{}
	h.mu.Unlock()
	return c
}

func (h *hub) unsubscribe(c chan struct{}) {
	h.mu.Lock()
	delete(h.subs, c)
	h.mu.Unlock()
}

// Change is a change of the interface holding a family's default route.
type Change struct {
	IPv6 bool
	// Old and New are the interfaces before and after the change; nil when the family had, or has, no default route.
	Old, New *net.Interface
}

func (c Change) String() string {
	family := "IPv4"
	if c.IPv6 {
		family = "IPv6"
	}
	return fmt.Sprintf("%s default interface %s -> %s", family, ifaceName(c.Old), ifaceName(c.New))
}

func ifaceName(iface *net.Interface) string {
	if iface == nil {
		return "none"
	}
	return iface.Name
}

// watchSettle is how long Watch lets a burst of route events settle before it looks the default interfaces up again.
const watchSettle = 200 * time.Millisecond

// Watch reports each change of the default-route interface of either family, as the OS announces route and interface changes,
// until ctx ends or the OS's events fail; the channel is then closed. Changes are looked up a short moment after a burst of
// events settles, so a route flapping within it may go unreported.
// The dialers and listen configs of the package look the interface up again on such events whether or not anything watches.
// Watch fails with errors.ErrUnsupported on a platform without route events, or with the error that kept them from opening.
func Watch(ctx context.Context) (<-chan Change, error) {
	return watch(ctx, events, func(ipv6 bool) (*net.Interface, error) { return DefaultInterface(ipv6) }, watchSettle)
}

func watch(ctx context.Context, h *hub, lookup func(ipv6 bool) (*net.Interface, error), settle time.Duration) (<-chan Change, error) {
	if err := h.start(); err != nil {
		return nil, err
	}
	wake := h.subscribe()
	var current [2]*net.Interface
	for i := range current {
		current[i], _ = lookup(i == 1)
	}
	changes := make(chan Change)
	go func() {
		defer close(changes)
		defer h.unsubscribe(wake)
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.failed:
				return
			case <-wake:
			}
			// Wait for the burst to settle, taking every event it brings as part of this one.
			timer := time.NewTimer(settle)
			for settled := false; !settled; {
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-wake:
					timer.Reset(settle)
				case <-timer.C:
					settled = true
				}
			}
			for i := range current {
				iface, _ := lookup(i == 1)
				if sameIface(current[i], iface) {
					continue
				}
				c := Change{IPv6: i == 1, Old: current[i], New: iface}
				current[i] = iface
				select {
				case changes <- c:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return changes, nil
}

func sameIface(a, b *net.Interface) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Index == b.Index && a.Name == b.Name
}
