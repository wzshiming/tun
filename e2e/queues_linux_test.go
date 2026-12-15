package e2e

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/tun/internal/privileged"
	"github.com/wzshiming/tun/internal/stack"
)

var ttQueuesRE = regexp.MustCompile(`numqueues (\d+) numdisabled (\d+)`)

// ttQueues returns how many queues of the TUN iface are attached and how many detached, as ip -d link shows them.
func ttQueues(t *testing.T, iface string) (attached, detached int) {
	t.Helper()
	out, err := exec.Command("ip", "-d", "link", "show", "dev", iface).CombinedOutput()
	if err != nil {
		t.Fatalf("ip -d link show dev %s: %v\n%s", iface, err, out)
	}
	m := ttQueuesRE.FindSubmatch(out)
	if m == nil {
		t.Fatalf("ip -d link show dev %s shows no queues:\n%s", iface, out)
	}
	attached, _ = strconv.Atoi(string(m[1]))
	detached, _ = strconv.Atoi(string(m[2]))
	return attached, detached
}

// TestE2ERootQueues opens a TUN of a queue a processor, whose queues past the first stay detached, getting no packets, until Serve reads them.
func TestE2ERootQueues(t *testing.T) {
	ttGate(t)
	if !privileged.IsElevated() {
		t.Skip("needs root")
	}
	if runtime.NumCPU() < 2 {
		t.Skip("one processor gets one queue")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg := ttConfig(nil)
	dev := ttOpen(t, ctx, cfg)
	want := min(runtime.NumCPU(), 8)
	if attached, detached := ttQueues(t, dev.Interface); attached != 1 || detached != want-1 {
		t.Fatalf("opened TUN has %d queues attached, %d detached, want 1 attached and %d detached", attached, detached, want-1)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- stack.Serve(ctx, dev, netflow.NewServeMux(), stack.Options{MTU: cfg.MTU})
	}()
	ttWaitFor(t, 10*time.Second, func() bool {
		attached, detached := ttQueues(t, dev.Interface)
		return attached == want && detached == 0
	}, fmt.Sprintf("Serve to attach the %d queues of %s", want, dev.Interface))
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Serve = %v, want %v", err, context.Canceled)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve still running 10s after cancel")
	}
}
