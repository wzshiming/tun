package wintun

import (
	"fmt"
	"testing"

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
