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

func TestParseReadsTheTextInOrder(t *testing.T) {
	want := [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	for _, s := range []string{"6ba7b810-9dad-11d1-80b4-00c04fd430c8", "{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}"} {
		if got, err := Parse(s); err != nil || got != want {
			t.Errorf("Parse(%q) = %x, %v; want %x", s, got, err, want)
		}
	}
	for _, s := range []string{
		"",
		"6ba7b8109dad11d180b400c04fd430c8",
		"{6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		"6ba7b810-9dad-11d1-80b4-00c04fd430c",
		"6ba7b810-9dad-11d1-80b4-00c04fd430cg",
		"6ba7b810+9dad-11d1-80b4-00c04fd430c8",
		"00000000-0000-0000-0000-000000000000",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = nil error, want one", s)
		}
	}
}
