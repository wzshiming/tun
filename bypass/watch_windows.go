//go:build windows

package bypass

import "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

// openRouteEvents registers for route and IP interface changes (NotifyRouteChange2 and NotifyIpInterfaceChange).
func openRouteEvents() (routeEvents, error) {
	e := &windowsEvents{c: make(chan struct{}, 1)}
	routes, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { e.notify() })
	if err != nil {
		return nil, err
	}
	// The process watches for as long as it runs, so the callbacks are unregistered only when the second fails to register.
	if _, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { e.notify() }); err != nil {
		routes.Unregister()
		return nil, err
	}
	return e, nil
}

// windowsEvents turns the callbacks, which run on threads of the OS, into wakes; one pending wake stands for many callbacks.
type windowsEvents struct{ c chan struct{} }

func (e *windowsEvents) notify() {
	select {
	case e.c <- struct{}{}:
	default:
	}
}

func (e *windowsEvents) wait() error {
	<-e.c
	return nil
}
