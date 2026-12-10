package guid

import (
	"crypto/sha256"
	"testing"
)

func TestFromNameHashesTheNamespacedName(t *testing.T) {
	sum := sha256.Sum256([]byte("github.com/wzshiming/tun\x00tun"))
	want := [16]byte(sum[:16])
	want[6] = want[6]&0x0f | 0x80
	want[8] = want[8]&0x3f | 0x80
	if got := FromName("tun"); got != want {
		t.Errorf("FromName(tun) = %x, want %x", got, want)
	}
}

func TestFromNameSetsVersion8AndTheRFCVariant(t *testing.T) {
	for _, name := range []string{"tun", "wg", ""} {
		g := FromName(name)
		if g[6]>>4 != 8 || g[8]>>6 != 0b10 {
			t.Errorf("FromName(%q) = %x, want version 8 and variant 10", name, g)
		}
	}
}

func TestFromNameDiffersByName(t *testing.T) {
	if FromName("tun") == FromName("wg") {
		t.Error("FromName(tun) == FromName(wg), want adapters of different names to differ")
	}
}
