package main

import (
	"bytes"
	"log"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/wzshiming/netflow/defaultroute/netlink"
	"github.com/wzshiming/tun"
)

// TestRunWithCleanCleansAndOpensNoDevice runs -clean in a new network namespace, which only root can make and where no rule is another run's.
func TestRunWithCleanCleansAndOpensNoDevice(t *testing.T) {
	logged := testCaptureLog(t)
	s := settings{clean: true, tun: tun.Config{Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, MTU: 1500}}
	err := netlink.InNewNetns(func() {
		if err := run(t.Context(), s); err != nil {
			t.Errorf("run with -clean = %v", err)
		}
		if got := logged.String(); !strings.Contains(got, "nothing of an earlier run is left") || strings.Contains(got, "interface") {
			t.Errorf("run with -clean logged %q, want that nothing is left, and no interface brought up", got)
		}
		s.tun.MTU = 1
		if err := run(t.Context(), s); err == nil {
			t.Error("run with -clean and an MTU of 1 = nil, want the config refused as when it opens a device")
		}
	})
	if err != nil {
		t.Skipf("unshare(CLONE_NEWNET): %v", err)
	}
}

// testCaptureLog returns what the log package writes until the test ends, without its date and time.
func testCaptureLog(t *testing.T) *syncBuffer {
	logged := &syncBuffer{}
	flags, out := log.Flags(), log.Writer()
	log.SetFlags(0)
	log.SetOutput(logged)
	t.Cleanup(func() {
		log.SetFlags(flags)
		log.SetOutput(out)
	})
	return logged
}

// syncBuffer is a bytes.Buffer safe to read while the log writes it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
