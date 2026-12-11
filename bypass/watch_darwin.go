//go:build darwin

package bypass

import "github.com/wzshiming/tun/internal/routesock"

// openRouteEvents reads the routing socket, which announces every route and interface change.
func openRouteEvents() (routeEvents, error) {
	m, err := routesock.Subscribe()
	if err != nil {
		return nil, err
	}
	return darwinEvents{m}, nil
}

type darwinEvents struct{ m *routesock.Monitor }

func (e darwinEvents) wait() error { return e.m.Wait() }
