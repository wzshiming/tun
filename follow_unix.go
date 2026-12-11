//go:build darwin || linux

package tun

import "time"

// followSettle is how long a burst of route events must go quiet before the configuration is checked against the routes again.
var followSettle = 200 * time.Millisecond

// settled calls check once each burst of the events wait returns has been quiet for d, until wait fails.
func settled(wait func() error, d time.Duration, check func()) {
	events := make(chan struct{}, 1)
	go func() {
		defer close(events)
		for wait() == nil {
			select {
			case events <- struct{}{}:
			default:
			}
		}
	}()
	for range events {
		timer := time.NewTimer(d)
		for quiet := false; !quiet; {
			select {
			case _, ok := <-events:
				if !ok {
					timer.Stop()
					return
				}
				timer.Reset(d)
			case <-timer.C:
				quiet = true
			}
		}
		check()
	}
}

// gatewayRoute is a default route: the interface it leaves through and its gateway.
type gatewayRoute struct {
	ifname, gateway string
}

// scopedKeeper ensures a route that follows the default route, darwin's default scoped to the default interface, once per default route:
// adding the route makes the routing socket announce a change too, and a route that cannot be added, or that the table does not show, must not be tried over and over.
type scopedKeeper struct {
	// ensured is the default route the scoped one was last ensured for, or found for.
	ensured gatewayRoute
	// seen tells that the routing table has held the scoped route for ensured since, so that it is ensured again should it go.
	seen bool
}

// check ensures the scoped route for current, the default route now, ok false when there is none: unless has finds it,
// with ensure when current differs from the default route it was ensured for last or that scoped route was seen since and has gone.
func (k *scopedKeeper) check(current gatewayRoute, ok bool, has func(gatewayRoute) bool, ensure func(gatewayRoute)) {
	switch {
	case !ok:
		// Once the default route is back, even the same, it gets its scoped route again: the interface losing its address took that with it.
		*k = scopedKeeper{}
	case has(current):
		k.ensured, k.seen = current, true
	case current != k.ensured || k.seen:
		k.ensured, k.seen = current, false
		ensure(current)
	}
}
