package wintun

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/tun/internal/guid"
)

func TestGUIDSpellsTheNameGUID(t *testing.T) {
	b := guid.FromName("tt0")
	want := fmt.Sprintf("{%X-%X-%X-%X-%X}", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	if got := GUID("tt0").String(); got != want {
		t.Errorf("GUID(tt0) = %s, want %s", got, want)
	}
}

func TestWindowsGUIDSpellsTheUUID(t *testing.T) {
	const want = "{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}"
	b, err := guid.Parse(want)
	if err != nil {
		t.Fatal(err)
	}
	if got := windowsGUID(b).String(); got != want {
		t.Errorf("windowsGUID(%x) = %s, want %s", b, got, want)
	}
}

func TestWaitDrained(t *testing.T) {
	const settle = 20 * time.Millisecond
	t.Run("drained", func(t *testing.T) {
		start := time.Now()
		if !waitDrained(&ringHeader{head: 8, tail: 8}, settle, 10*time.Second) {
			t.Error("a drained ring did not count as drained")
		}
		if took := time.Since(start); took < settle {
			t.Errorf("returned after %v, want the ring drained for %v", took, settle)
		}
	})
	t.Run("ended", func(t *testing.T) {
		if !waitDrained(&ringHeader{head: ^uint32(0), tail: 8}, settle, 10*time.Second) {
			t.Error("an ended ring did not count as drained")
		}
	})
	t.Run("held", func(t *testing.T) {
		if waitDrained(&ringHeader{tail: 8}, settle, 50*time.Millisecond) {
			t.Error("a ring with a packet out counted as drained")
		}
	})
	t.Run("drained later", func(t *testing.T) {
		r := &ringHeader{tail: 8}
		var done atomic.Bool
		time.AfterFunc(50*time.Millisecond, func() {
			done.Store(true)
			atomic.StoreUint32(&r.head, 8)
		})
		if !waitDrained(r, settle, 10*time.Second) || !done.Load() {
			t.Error("did not wait for the packet that was out")
		}
	})
}
