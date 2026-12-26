package stack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
)

func TestUDPSessionRepliesAlternatingSourcesEachArriveFromTheirOwn(t *testing.T) {
	for _, fam := range udpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			sources := []netip.AddrPort{fam.first, fam.unseen, fam.unseen, fam.first, fam.unseen}
			errs := make(chan error, 1)
			env, _ := udpSessionServe(t, func(_ context.Context, f netflow.Flow) {
				conn, err := netflow.Accept(f)
				if err != nil {
					errs <- err
					return
				}
				conn.SetReadDeadline(time.Now().Add(testWait))
				udpReadFrom(conn)
				for i, src := range sources {
					if _, err := conn.(net.PacketConn).WriteTo(fmt.Appendf(nil, "reply %d", i), net.UDPAddrFromAddrPort(src)); err != nil {
						errs <- fmt.Errorf("WriteTo #%d from %v: %w", i, src, err)
						return
					}
				}
				errs <- nil
			})
			conn := env.listenUDP(t, fam.client)
			testSendTo(t, conn, []byte("open"), fam.first)
			if err := testReceive(t, errs, "handler WriteTo"); err != nil {
				t.Fatal(err)
			}
			for i, src := range sources {
				if got, want := testRecvFrom(t, conn), (udpRead{fmt.Sprintf("reply %d", i), src, nil}); got != want {
					t.Fatalf("client got %+v, want %+v", got, want)
				}
			}
		})
	}
}

// routeDead reports whether r's address endpoint has no reference left, which Acquire reports by panicking.
func routeDead(r *stack.Route) (dead bool) {
	defer func() { dead = recover() != nil }()
	r.Acquire()
	r.Release()
	return false
}

func TestRouteCacheReusesRouteAndReleasesItsTemporaryAddress(t *testing.T) {
	g := &gateway{}
	s, _, err := g.newStack(nil, nil, nil, Options{MTU: testMTU})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Destroy()
	c := &routeCache{s: s}
	// Neither address is the stack's own, so each route holds a temporary address that only its references keep.
	a, b, client := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), testClient4

	first, e := c.get(header.IPv4ProtocolNumber, a, client)
	if e != nil {
		t.Fatalf("get from %v: %s", a, e)
	}
	first.Release()
	again, e := c.get(header.IPv4ProtocolNumber, a, client)
	if e != nil {
		t.Fatalf("get from %v again: %s", a, e)
	}
	again.Release()
	if again != first {
		t.Fatalf("second get from %v looked its route up again, want the cached one", a)
	}

	other, e := c.get(header.IPv4ProtocolNumber, b, client)
	if e != nil {
		t.Fatalf("get from %v: %s", b, e)
	}
	other.Release()
	if other == first {
		t.Fatalf("get from %v returned the route from %v", b, a)
	}
	if !routeDead(first) {
		t.Fatalf("route from %v still referenced after the cache moved to %v", a, b)
	}
	if routeDead(other) {
		t.Fatalf("cached route from %v released while cached", b)
	}

	c.release()
	if !routeDead(other) {
		t.Fatalf("route from %v still referenced after release", b)
	}
	// After release a reply still gets a route, which the caller's Release frees.
	late, e := c.get(header.IPv4ProtocolNumber, b, client)
	if e != nil {
		t.Fatalf("get after release: %s", e)
	}
	late.Release()
	if !routeDead(late) {
		t.Fatalf("route got after release still referenced once its caller released it")
	}
}
