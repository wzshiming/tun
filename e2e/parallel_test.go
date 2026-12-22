package e2e

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/netflow"

	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/stack"
)

// TestE2ERootParallelDownloads downloads over 8 connections at once through gVisor's TCP, over and over.
// Their windows together exceed what Wintun's ring and the link's queue take, and a packet dropped there, where the system only is slower for a moment,
// leaves its connection to gVisor's retransmission timeouts, which double, so that it gets nothing for many seconds.
func TestE2ERootParallelDownloads(t *testing.T) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root or an elevated process")
	}
	const size = 32 << 20
	chunk := make([]byte, 256<<10)
	handler := netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		if f.Network() != "tcp" {
			f.Reject()
			return
		}
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		defer conn.Close()
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	})
	for _, mtu := range []int{9000, 32000} {
		cfg := ttConfig(nil)
		cfg.MTU = mtu
		// Routing these alone keeps the runner's own traffic off the TUN.
		cfg.Routes = ttPrefixes("198.51.100.0/24", "2001:db8:51::/64")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dev := ttOpen(t, ctx, cfg)
		targets := []string{"198.51.100.1:5201", "[2001:db8:51::1]:5201"}
		// IPv6 may be missing on the runner, which only warns.
		if len(dev.Warnings) > 0 {
			t.Logf("Open warned, IPv6 left out: %q", dev.Warnings)
			targets = targets[:1]
		}
		served := make(chan error, 1)
		go func() {
			served <- stack.Serve(ctx, dev, handler, stack.Options{MTU: cfg.MTU, Addresses: cfg.Addresses})
		}()
		rounds := 0
		for start := time.Now(); time.Since(start) < 15*time.Second && !t.Failed(); rounds++ {
			target := targets[rounds%len(targets)]
			var downloads sync.WaitGroup
			for range 8 {
				downloads.Go(func() {
					conn, err := net.DialTimeout("tcp", target, 10*time.Second)
					if err != nil {
						t.Error(err)
						return
					}
					defer conn.Close()
					buf := make([]byte, 256<<10)
					got := 0
					for {
						conn.SetReadDeadline(time.Now().Add(5 * time.Second))
						n, err := conn.Read(buf)
						got += n
						if errors.Is(err, io.EOF) && got == size {
							return
						}
						if err != nil {
							t.Errorf("MTU %d, round %d, %s: read %d of %d bytes, then: %v", mtu, rounds, target, got, size, err)
							return
						}
					}
				})
			}
			downloads.Wait()
		}
		t.Logf("MTU %d: %d rounds", mtu, rounds)
		cancel()
		if err := <-served; !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve = %v, want %v", err, context.Canceled)
		}
	}
}
