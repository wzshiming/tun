//go:build darwin || linux

package netconf

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestSettledChecksOnceABurstGoesQuiet(t *testing.T) {
	events := make(chan error)
	checks := make(chan struct{}, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		settled(func() error { return <-events }, 50*time.Millisecond, func() { checks <- struct{}{} })
	}()
	for range 3 {
		events <- nil
	}
	select {
	case <-checks:
	case <-time.After(5 * time.Second):
		t.Fatal("no check within 5s of a burst")
	}
	select {
	case <-checks:
		t.Error("a burst of 3 events checked twice, want once")
	case <-time.After(150 * time.Millisecond):
	}
	events <- nil
	select {
	case <-checks:
	case <-time.After(5 * time.Second):
		t.Fatal("no check within 5s of a second burst")
	}
	events <- errors.New("tt: closed")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("settled still running 5s after wait failed")
	}
}

func TestScopedKeeperEnsuresOncePerDefaultRoute(t *testing.T) {
	en0, en0Other, en1 := gatewayRoute{"en0", "10.0.0.1"}, gatewayRoute{"en0", "192.168.1.1"}, gatewayRoute{"en1", "10.0.0.1"}
	var table map[gatewayRoute]bool
	var ensured []gatewayRoute
	// fails, when set, keeps ensure from adding the route, as a route command that fails does.
	fails := false
	has := func(r gatewayRoute) bool { return table[r] }
	ensure := func(r gatewayRoute) {
		ensured = append(ensured, r)
		if !fails {
			table[r] = true
		}
	}
	k := &scopedKeeper{}
	table = map[gatewayRoute]bool{en0: true}
	step := func(current gatewayRoute, ok bool, want ...gatewayRoute) {
		t.Helper()
		ensured = nil
		k.check(current, ok, has, ensure)
		if !slices.Equal(ensured, want) {
			t.Errorf("check(%+v, %t) ensured %+v, want %+v", current, ok, ensured, want)
		}
	}
	step(en0, true)
	// Our own add announces itself, and the check that follows finds the route there.
	step(en1, true, en1)
	step(en1, true)
	// Another Wi-Fi network: same interface, another gateway.
	step(en0Other, true, en0Other)
	step(en0Other, true)
	// The scoped route goes while the default stays: ensured again, once.
	delete(table, en0Other)
	step(en0Other, true, en0Other)
	step(en0Other, true)
	// A route that cannot be added is tried once per default route, not on every event its own failure announces.
	delete(table, en0Other)
	fails = true
	step(en0Other, true, en0Other)
	step(en0Other, true)
	step(en0Other, true)
	// The default route going and coming back, even the same, tries again.
	step(en0Other, false)
	step(en0Other, true, en0Other)
}
