//go:build linux

package netlink

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMonitorAnnouncesRouteAndLinkChanges(t *testing.T) {
	ttInNetns(t, func() {
		m, err := Subscribe(RouteGroups)
		if err != nil {
			t.Errorf("Subscribe: %v", err)
			return
		}
		defer m.Close()
		lo, err := net.InterfaceByName("lo")
		if err != nil {
			t.Errorf("InterfaceByName(lo): %v", err)
			return
		}
		waited := make(chan error, 1)
		go func() { waited <- m.Wait() }()
		if err := SetUp(lo.Index); err != nil {
			t.Errorf("SetUp(lo): %v", err)
			return
		}
		select {
		case err := <-waited:
			if err != nil {
				t.Errorf("Wait after bringing lo up = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Wait did not return within 5s of lo coming up")
			return
		}
		// Drain what bringing lo up announced, then expect the route.
		for drained := false; !drained; {
			go func() { waited <- m.Wait() }()
			select {
			case <-waited:
			case <-time.After(100 * time.Millisecond):
				drained = true
			}
		}
		if err := AddRoute(lo.Index, netip.MustParsePrefix("198.18.0.0/15"), unix.RT_TABLE_MAIN); err != nil {
			t.Errorf("AddRoute: %v", err)
			return
		}
		select {
		case err := <-waited:
			if err != nil {
				t.Errorf("Wait after adding a route = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Wait did not return within 5s of a route being added")
		}
	})
}

func TestMonitorCloseEndsWait(t *testing.T) {
	m, err := Subscribe(RouteGroups)
	if err != nil {
		t.Skipf("Subscribe: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- m.Wait() }()
	time.Sleep(10 * time.Millisecond)
	m.Close()
	select {
	case err := <-waited:
		if err == nil {
			t.Error("Wait after Close = nil, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait still pending 5s after Close")
	}
}
