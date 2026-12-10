// Package frame carries JSON values over a stream as frames: a 4-byte big-endian length, then that many bytes of JSON.
package frame

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// Max bounds the JSON payload of a frame.
const Max = 65536

// Append appends v's frame to b.
func Append(b []byte, v any) ([]byte, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return b, err
	}
	if len(payload) > Max {
		return b, fmt.Errorf("tun: frame payload of %d bytes exceeds %d", len(payload), Max)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...), nil
}

// Write writes v's frame to w in one write, and nothing when v does not fit one.
func Write(w io.Writer, v any) error {
	b, err := Append(nil, v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Read reads a frame from r and decodes its payload into v.
func Read(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > Max {
		return fmt.Errorf("tun: frame payload of %d bytes exceeds %d", n, Max)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, v)
}
