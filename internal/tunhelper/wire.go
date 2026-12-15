// The frames of the helper carry JSON values over a stream: a 4-byte big-endian length, then that many bytes of JSON.

package tunhelper

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// frameMax bounds the JSON payload of a frame.
const frameMax = 65536

// appendFrame appends v's frame to b.
func appendFrame(b []byte, v any) ([]byte, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return b, err
	}
	if len(payload) > frameMax {
		return b, fmt.Errorf("tun: frame payload of %d bytes exceeds %d", len(payload), frameMax)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...), nil
}

// writeFrame writes v's frame to w in one write, and nothing when v does not fit one.
func writeFrame(w io.Writer, v any) error {
	b, err := appendFrame(nil, v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// readFrame reads a frame from r and decodes its payload into v.
func readFrame(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > frameMax {
		return fmt.Errorf("tun: frame payload of %d bytes exceeds %d", n, frameMax)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}
