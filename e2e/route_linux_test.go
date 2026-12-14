package e2e

import (
	"net"
	"net/netip"

	"github.com/wzshiming/netflow/defaultroute/netlink"
)

// ttKernelRoute returns the interface the kernel routes dst through, asked over netlink so no ip command is needed.
func ttKernelRoute(dst netip.Addr) (string, error) {
	r, err := netlink.RouteGet(dst)
	if err != nil {
		return "", err
	}
	iface, err := net.InterfaceByIndex(r.Index)
	if err != nil {
		return "", err
	}
	return iface.Name, nil
}
