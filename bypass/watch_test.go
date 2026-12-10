package bypass

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// ttChanges is a changeSource whose generation a test bumps by hand, as the hub does on each route event.
type ttChanges struct {
	gen      uint64
	watching bool
}

func (c *ttChanges) generation() (uint64, bool) { return c.gen, c.watching }

func TestNewDialerLooksUpAgainAfterChangeEvent(t *testing.T) {
	l, b := &ttLookup{}, &ttBinder{}
	changes := &ttChanges{watching: true}
	control := newDialer(ttCaptureAll, l.lookup, b.bind, ttNow, changes).Control
	dial := func() {
		t.Helper()
		if err := control("tcp4", "198.18.5.5:80", &ttRawConn{}); err != nil {
			t.Fatalf("Control error = %v", err)
		}
	}
	dial()
	dial()
	if len(l.families) != 1 {
		t.Fatalf("lookups = %d for two dials with no event between, want 1", len(l.families))
	}
	changes.gen++
	dial()
	if len(l.families) != 2 {
		t.Fatalf("lookups = %d after a change event, want 2: the dial after the event reused the stale interface", len(l.families))
	}
	if got := b.calls[2].iface; got != ttIface(2) {
		t.Errorf("dial after the event bound to %+v, want the new lookup's %+v", got, ttIface(2))
	}
}

func TestNewListenConfigLooksUpAgainAfterChangeEvent(t *testing.T) {
	l, b := &ttLookup{}, &ttBinder{}
	changes := &ttChanges{watching: true}
	control := newListenConfig(l.lookup, b.bind, ttNow, changes).Control
	for i := range 3 {
		if i == 2 {
			changes.gen++
		}
		if err := control("udp4", "0.0.0.0:0", &ttRawConn{}); err != nil {
			t.Fatalf("Control #%d error = %v", i+1, err)
		}
	}
	if len(l.families) != 2 {
		t.Errorf("lookups = %d for two listens and one after an event, want 2", len(l.families))
	}
}

func TestRouteCacheKeepsLookupLongerWhileWatching(t *testing.T) {
	var cache routeCache
	l := &ttLookup{}
	for _, at := range []time.Duration{0, ttPastTTL, watchedRouteTTL - time.Millisecond} {
		if _, err := cache.get(false, ttT0.Add(at), 0, true, l.lookup); err != nil {
			t.Fatalf("get at +%v error = %v", at, err)
		}
	}
	if len(l.families) != 1 {
		t.Fatalf("lookups = %d within the watched TTL, want 1", len(l.families))
	}
	if _, err := cache.get(false, ttT0.Add(watchedRouteTTL+time.Millisecond), 0, true, l.lookup); err != nil {
		t.Fatal(err)
	}
	if len(l.families) != 2 {
		t.Errorf("lookups = %d past the watched TTL, want 2: the fallback TTL did not expire the entry", len(l.families))
	}
}

func TestRouteCacheDropsEntryOnNewGeneration(t *testing.T) {
	var cache routeCache
	l := &ttLookup{err: ttErrLookup}
	if _, err := cache.get(false, ttT0, 0, true, l.lookup); !errors.Is(err, ttErrLookup) {
		t.Fatalf("first get error = %v, want %v", err, ttErrLookup)
	}
	l.err = nil
	if got, err := cache.get(false, ttT0, 1, true, l.lookup); err != nil || got != ttIface(2) {
		t.Errorf("get in the next generation = (%+v, %v), want a fresh lookup's (%+v, nil): a cached failure outlived the change", got, err, ttIface(2))
	}
}

// ttEvents is a routeEvents fed by a test: each value sent on c is one event, or the error that ends the subscription.
type ttEvents struct{ c chan error }

func (e *ttEvents) wait() error { return <-e.c }

func ttHub(t *testing.T) (*hub, *ttEvents) {
	t.Helper()
	ev := &ttEvents{c: make(chan error)}
	h := newHub(func() (routeEvents, error) { return ev, nil })
	if err := h.start(); err != nil {
		t.Fatalf("start error = %v", err)
	}
	return h, ev
}

func TestHubCountsEvents(t *testing.T) {
	h, ev := ttHub(t)
	if gen, watching := h.generation(); gen != 0 || !watching {
		t.Fatalf("generation before any event = (%d, %t), want (0, true)", gen, watching)
	}
	ev.c <- nil
	ev.c <- nil
	// The third send returns once the hub has handled the second event and waits again.
	ev.c <- nil
	if gen, _ := h.generation(); gen < 2 {
		t.Errorf("generation after three events = %d, want at least 2", gen)
	}
}

func TestHubStopsWatchingWhenEventsFail(t *testing.T) {
	h, ev := ttHub(t)
	ev.c <- errors.New("tt: socket closed")
	<-h.failed
	gen, watching := h.generation()
	if watching || gen == 0 {
		t.Errorf("generation after the events failed = (%d, %t), want a bumped generation and not watching", gen, watching)
	}
	if err := h.start(); err == nil {
		t.Error("start after the events failed returned nil, want the failure")
	}
}

func TestHubWithoutEventsNeverWatches(t *testing.T) {
	h := newHub(nil)
	if err := h.start(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("start error = %v, want errors.ErrUnsupported", err)
	}
	if _, watching := h.generation(); watching {
		t.Error("watching = true without an event source")
	}
	if _, err := watch(t.Context(), h, nil, 0); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("watch error = %v, want errors.ErrUnsupported", err)
	}
}

func TestHubOpenFailure(t *testing.T) {
	errOpen := errors.New("tt: no route socket")
	h := newHub(func() (routeEvents, error) { return nil, errOpen })
	if err := h.start(); !errors.Is(err, errOpen) {
		t.Errorf("start error = %v, want %v", err, errOpen)
	}
}

// ttIfaces is a DefaultInterface stand-in a test switches between interfaces.
type ttIfaces struct {
	mu      sync.Mutex
	current [2]*net.Interface
}

func (f *ttIfaces) set(ipv6 bool, iface *net.Interface) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	if ipv6 {
		i = 1
	}
	f.current[i] = iface
}

func (f *ttIfaces) lookup(ipv6 bool) (*net.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	if ipv6 {
		i = 1
	}
	if f.current[i] == nil {
		return nil, ErrNoDefaultRoute
	}
	return f.current[i], nil
}

func ttReceive(t *testing.T, changes <-chan Change) Change {
	t.Helper()
	select {
	case c, ok := <-changes:
		if !ok {
			t.Fatal("changes closed, want a change")
		}
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no change within 5s")
	}
	return Change{}
}

func TestWatchReportsDefaultInterfaceChanges(t *testing.T) {
	h, ev := ttHub(t)
	eth0, wlan0 := &net.Interface{Index: 2, Name: "eth0"}, &net.Interface{Index: 3, Name: "wlan0"}
	ifaces := &ttIfaces{}
	ifaces.set(false, eth0)
	changes, err := watch(t.Context(), h, ifaces.lookup, time.Millisecond)
	if err != nil {
		t.Fatalf("watch error = %v", err)
	}

	ifaces.set(false, wlan0)
	ev.c <- nil
	if got, want := ttReceive(t, changes).String(), "IPv4 default interface eth0 -> wlan0"; got != want {
		t.Errorf("change = %q, want %q", got, want)
	}

	// An event that changes neither family's interface reports nothing; the IPv6 one that follows reports only itself.
	ev.c <- nil
	time.Sleep(20 * time.Millisecond)
	ifaces.set(true, eth0)
	ev.c <- nil
	if got, want := ttReceive(t, changes).String(), "IPv6 default interface none -> eth0"; got != want {
		t.Errorf("change = %q, want %q", got, want)
	}

	ifaces.set(false, nil)
	ev.c <- nil
	c := ttReceive(t, changes)
	if c.IPv6 || c.Old != wlan0 || c.New != nil {
		t.Errorf("change = %+v, want IPv4 wlan0 -> nil", c)
	}
}

func TestWatchCoalescesBurst(t *testing.T) {
	h, ev := ttHub(t)
	ifaces := &ttIfaces{}
	ifaces.set(false, &net.Interface{Index: 2, Name: "eth0"})
	changes, err := watch(t.Context(), h, ifaces.lookup, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("watch error = %v", err)
	}
	// The interface flaps within the burst and ends where it started: nothing to report.
	ifaces.set(false, &net.Interface{Index: 3, Name: "wlan0"})
	ev.c <- nil
	ifaces.set(false, &net.Interface{Index: 2, Name: "eth0"})
	ev.c <- nil
	ifaces.set(false, &net.Interface{Index: 4, Name: "usb0"})
	ev.c <- nil
	var got []string
	got = append(got, ttReceive(t, changes).String())
	select {
	case c := <-changes:
		got = append(got, c.String())
	case <-time.After(150 * time.Millisecond):
	}
	if want := []string{"IPv4 default interface eth0 -> usb0"}; !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
}

func TestWatchClosesWhenContextEnds(t *testing.T) {
	h, _ := ttHub(t)
	ctx, cancel := context.WithCancel(t.Context())
	changes, err := watch(ctx, h, (&ttIfaces{}).lookup, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case _, ok := <-changes:
		if ok {
			t.Error("received a change, want the channel closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("changes not closed within 5s of the context ending")
	}
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	if n != 0 {
		t.Errorf("hub holds %d subscriptions after the Watch ended, want 0", n)
	}
}

func TestWatchClosesWhenEventsFail(t *testing.T) {
	h, ev := ttHub(t)
	changes, err := watch(t.Context(), h, (&ttIfaces{}).lookup, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ev.c <- errors.New("tt: socket closed")
	select {
	case _, ok := <-changes:
		if ok {
			t.Error("received a change, want the channel closed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("changes not closed within 5s of the events failing")
	}
}
