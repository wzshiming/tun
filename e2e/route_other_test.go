//go:build !linux

package e2e

import (
	"errors"
	"net/netip"
)

func ttKernelRoute(netip.Addr) (string, error) { return "", errors.ErrUnsupported }
