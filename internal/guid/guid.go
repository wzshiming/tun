// Package guid derives a stable UUID from a name.
package guid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// FromName derives a UUID from name: SHA-256 of the namespaced name, cut to 16 bytes and marked version 8 (RFC 9562), variant 10.
func FromName(name string) [16]byte {
	sum := sha256.Sum256([]byte("github.com/wzshiming/tun\x00" + name))
	g := [16]byte(sum[:16])
	g[6] = g[6]&0x0f | 0x80
	g[8] = g[8]&0x3f | 0x80
	return g
}

// Parse reads a UUID written as 32 hexadecimal digits in groups of 8, 4, 4, 4 and 12 joined by hyphens, in braces or not, as Windows writes a GUID;
// the bytes are in the order of the text, that of FromName. The nil UUID, all zeros, is no UUID of an adapter and an error.
func Parse(s string) ([16]byte, error) {
	var g [16]byte
	text := s
	if strings.HasPrefix(text, "{") && strings.HasSuffix(text, "}") {
		text = text[1 : len(text)-1]
	}
	bad := fmt.Errorf("%q is not a GUID like 6ba7b810-9dad-11d1-80b4-00c04fd430c8", s)
	if len(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-' {
		return g, bad
	}
	digits := text[0:8] + text[9:13] + text[14:18] + text[19:23] + text[24:36]
	if _, err := hex.Decode(g[:], []byte(digits)); err != nil {
		return g, bad
	}
	if g == ([16]byte{}) {
		return g, fmt.Errorf("%q is the nil GUID", s)
	}
	return g, nil
}
