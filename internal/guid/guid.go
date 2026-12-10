// Package guid derives a stable UUID from a name.
package guid

import "crypto/sha256"

// FromName derives a UUID from name: SHA-256 of the namespaced name, cut to 16 bytes and marked version 8 (RFC 9562), variant 10.
func FromName(name string) [16]byte {
	sum := sha256.Sum256([]byte("github.com/wzshiming/tun\x00" + name))
	g := [16]byte(sum[:16])
	g[6] = g[6]&0x0f | 0x80
	g[8] = g[8]&0x3f | 0x80
	return g
}
