//go:build linux

package bypass

import "github.com/wzshiming/tun/internal/netlink"

// openRouteEvents subscribes over netlink to link, route and policy rule changes, all of which may move the default route.
func openRouteEvents() (routeEvents, error) {
	m, err := netlink.Subscribe(netlink.RouteGroups)
	if err != nil {
		return nil, err
	}
	return linuxEvents{m}, nil
}

type linuxEvents struct{ m *netlink.Monitor }

func (e linuxEvents) wait() error { return e.m.Wait() }
