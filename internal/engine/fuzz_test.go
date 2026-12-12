package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/wzshiming/tun/internal/frame"
)

// FuzzHelperRequest feeds the elevated helper's request decoding arbitrary bytes, as an unprivileged parent may send any:
// reading and validating it must not panic, and a Config Validate accepts must have its routes computed without panicking.
func FuzzHelperRequest(f *testing.F) {
	seed := func(v any) []byte {
		payload, _ := json.Marshal(v)
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
	}
	f.Add(seed(Config{Name: "tun", Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"), MTU: 1500, Bypass: ttPrefixes("127.0.0.0/8", "::/8"), Include: ttPrefixes("64:ff9b::/96")}))
	f.Add(seed(map[string]any{"addresses": []string{"10.0.0.1/0"}, "mtu": 1280}))
	f.Add(seed(map[string]any{"addresses": []string{"::ffff:10.0.0.1/120"}, "mtu": 65535}))
	f.Add([]byte{0, 0, 0, 2, '{', '}'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		var cfg Config
		if err := frame.Read(bytes.NewReader(data), &cfg); err != nil {
			return
		}
		if Validate(cfg) != nil {
			return
		}
		for _, p := range CaptureRoutes(cfg) {
			if !p.IsValid() {
				t.Fatalf("CaptureRoutes(%+v) holds the invalid prefix %v", cfg, p)
			}
		}
		installRoutes(cfg)
	})
}
