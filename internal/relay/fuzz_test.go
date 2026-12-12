package relay

import (
	"bytes"
	"net"
	"testing"
)

// FuzzRelayRead feeds a relay Device arbitrary bytes from its conn, as the helper at the other end may send any:
// Read must not panic, and must return the packets of well-formed frames, whole and in order, until the first that is not.
func FuzzRelayRead(f *testing.F) {
	f.Add(ttRelayFrames([]byte("a"), []byte("bc"), []byte{}))
	f.Add(append(ttRelayFrames([]byte("good")), 0xff, 0xff, 0xff, 0xff))
	f.Add([]byte{0, 0, 0, 9, 'p', 'a', 'r', 't'})
	f.Add([]byte{0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		var want [][]byte
		for rest := data; len(rest) >= 4; {
			n := int(rest[0])<<24 | int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
			if n > 1500 || len(rest)-4 < n {
				break
			}
			want = append(want, rest[4:4+n])
			rest = rest[4+n:]
		}

		a, b := net.Pipe()
		go func() {
			b.Write(data)
			b.Close()
		}()
		dev := New(a, "relay0", 1500)
		defer dev.Close()
		bufs := make([][]byte, batchSize)
		for i := range bufs {
			// Room for a packet of the MTU, as Serve gives, behind an offset.
			bufs[i] = make([]byte, 16+1500)
		}
		sizes := make([]int, len(bufs))
		var got [][]byte
		for {
			n, err := dev.Read(bufs, sizes, 16)
			for i := range n {
				got = append(got, bytes.Clone(bufs[i][16:16+sizes[i]]))
			}
			if err != nil {
				break
			}
		}
		if len(got) != len(want) {
			t.Fatalf("Read returned %d packets, want the %d of the well-formed frames", len(got), len(want))
		}
		for i := range got {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("packet %d = %q, want %q", i, got[i], want[i])
			}
		}
	})
}
