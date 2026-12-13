package bypass

import (
	"errors"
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
	control := newDialer(ttFixed(ttCaptureAll), l.lookup, b.bind, ttNow, changes).Control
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
	control := newListenConfig(ttFixed(ttCaptureAll), l.lookup, b.bind, ttNow, changes).Control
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
	l := &ttLookup{err: errLookup}
	if _, err := cache.get(false, ttT0, 0, true, l.lookup); !errors.Is(err, errLookup) {
		t.Fatalf("first get error = %v, want %v", err, errLookup)
	}
	l.err = nil
	if got, err := cache.get(false, ttT0, 1, true, l.lookup); err != nil || got != ttIface(2) {
		t.Errorf("get in the next generation = (%+v, %v), want a fresh lookup's (%+v, nil): a cached failure outlived the change", got, err, ttIface(2))
	}
}

// ttEvents is a routeEvents fed by a test: each value sent on c is one event, or the error that ends the subscription.
