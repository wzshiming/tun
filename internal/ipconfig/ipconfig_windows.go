// Package ipconfig configures an interface's addresses and routes through the IP Helper API, one address family at a time.
package ipconfig

import (
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// LUID configures the interface with this LUID.
type LUID winipcfg.LUID

func family(v6 bool) winipcfg.AddressFamily {
	if v6 {
		return windows.AF_INET6
	}
	return windows.AF_INET
}

// SetInterface sets the family's MTU and metric 0, and turns off router discovery and duplicate address detection.
// It mirrors configureInterface in golang.zx2c4.com/wireguard/windows/tunnel/addressconfig.go.
// It also turns on the weak host model of the interface. Under the strong host model, a socket bound to the address of
// another interface, as WebRTC binds one to each, may only leave through that interface, past the TUN. With weak host
// send it takes the routes of the TUN like any socket, and with weak host receive the answer to that address, which
// the TUN writes back, is taken in rather than dropped.
func (c LUID) SetInterface(v6 bool, mtu int) error {
	row, err := winipcfg.LUID(c).IPInterface(family(v6))
	if err != nil {
		return err
	}
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.NLMTU = uint32(mtu)
	row.UseAutomaticMetric = false
	row.Metric = 0
	row.WeakHostSend = true
	row.WeakHostReceive = true
	return row.Set()
}

// SetAddress makes addr the only address of its family.
func (c LUID) SetAddress(addr netip.Prefix) error {
	return winipcfg.LUID(c).SetIPAddressesForFamily(family(addr.Addr().Is6()), []netip.Prefix{addr})
}

// AddRoutes routes each destination on-link into the interface with metric 0.
// It adds rather than sets the routes, as setting would flush the subnet route the address brought.
func (c LUID) AddRoutes(v6 bool, routes []netip.Prefix) error {
	nextHop := netip.IPv4Unspecified()
	if v6 {
		nextHop = netip.IPv6Unspecified()
	}
	rows := make([]*winipcfg.RouteData, len(routes))
	for i, p := range routes {
		rows[i] = &winipcfg.RouteData{Destination: p, NextHop: nextHop, Metric: 0}
	}
	return winipcfg.LUID(c).AddRoutes(rows)
}

// FlushAddresses deletes the family's addresses from the interface.
func (c LUID) FlushAddresses(v6 bool) error {
	return winipcfg.LUID(c).FlushIPAddresses(family(v6))
}

// DeleteRoutes deletes the routes AddRoutes added.
func (c LUID) DeleteRoutes(v6 bool, routes []netip.Prefix) error {
	nextHop := netip.IPv4Unspecified()
	if v6 {
		nextHop = netip.IPv6Unspecified()
	}
	for _, p := range routes {
		if err := winipcfg.LUID(c).DeleteRoute(p, nextHop); err != nil {
			return err
		}
	}
	return nil
}
