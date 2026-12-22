//go:build windows

package e2e

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/netflow"

	"github.com/wzshiming/tun/internal/stack"
)

// TestE2EWindowsCloseBusy closes the TUN with TCP connections through it at full speed, over and over, while Windows still has packets written to it.
// Closing it before Wintun's driver is done with them stops the machine at times, which takes the whole job with it.
func TestE2EWindowsCloseBusy(t *testing.T) {
	ttWinGate(t)
	cfg := ttConfig(ttWinBypass)
	cfg.MTU = 9000
	const target = "198.51.100.1:5201"
	// The conn's first byte says which way it goes: d to the client, u from it.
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
		way := make([]byte, 1)
		if _, err := io.ReadFull(conn, way); err == nil {
			ttMove(conn, way[0] == 'd')
		}
	})
	for range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		dev := ttOpen(t, ctx, cfg)
		served := make(chan error, 1)
		go func() {
			served <- stack.Serve(ctx, dev, handler, stack.Options{MTU: cfg.MTU, Addresses: cfg.Addresses})
		}()
		for i := range 8 {
			conn, err := net.DialTimeout("tcp4", target, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			// Closing the TUN may leave the conn without a reset.
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write([]byte{"du"[i%2]}); err != nil {
				t.Fatal(err)
			}
			go func() {
				defer conn.Close()
				ttMove(conn, i%2 == 1)
			}()
		}
		time.Sleep(200 * time.Millisecond)
		cancel()
		if err := <-served; !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve = %v, want %v", err, context.Canceled)
		}
		dev.Close()
	}
}

// ttMove writes to conn, or reads from it, until that fails.
func ttMove(conn net.Conn, write bool) {
	buf := make([]byte, 256<<10)
	for {
		var err error
		if write {
			_, err = conn.Write(buf)
		} else {
			_, err = conn.Read(buf)
		}
		if err != nil {
			return
		}
	}
}
