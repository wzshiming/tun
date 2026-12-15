package tunhelper

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

type ttValue struct {
	Name      string         `json:"name"`
	Addresses []netip.Prefix `json:"addresses"`
	MTU       int            `json:"mtu"`
}

func TestRoundTrip(t *testing.T) {
	want := ttValue{Name: "tt0", Addresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}, MTU: 1500}
	var buf bytes.Buffer
	if err := writeFrame(&buf, want); err != nil {
		t.Fatalf("Write: %v", err)
	}
	b := buf.Bytes()
	if len(b) < 4 || int(binary.BigEndian.Uint32(b)) != len(b)-4 || !json.Valid(b[4:]) {
		t.Fatalf("frame %q is not a 4-byte big-endian length followed by that many bytes of JSON", b)
	}
	var got ttValue
	// One byte per Read, as a stream socket may deliver it.
	if err := readFrame(iotest.OneByteReader(bytes.NewReader(b)), &got); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip = %+v, want %+v", got, want)
	}
}

// ttFrame crafts a frame whose header announces length bytes, whatever the payload's actual size.
func ttFrame(length int, payload string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(length)), payload...)
}

// ttJSONString returns a JSON string literal exactly n bytes long.
func ttJSONString(n int) string {
	return `"` + strings.Repeat("a", n-2) + `"`
}

func TestPayloadLimitIs65536Bytes(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, strings.Repeat("a", 65537-2)); err == nil || buf.Len() != 0 {
		t.Errorf("Write of a 65537-byte payload = %v after writing %d bytes, want an error and nothing written", err, buf.Len())
	}
	for _, tc := range []struct {
		size    int
		wantErr bool
	}{
		{65536, false},
		{65537, true},
	} {
		var got string
		err := readFrame(bytes.NewReader(ttFrame(tc.size, ttJSONString(tc.size))), &got)
		if tc.wantErr && err == nil {
			t.Errorf("Read accepted a %d-byte payload", tc.size)
		}
		if !tc.wantErr && (err != nil || len(got) != tc.size-2) {
			t.Errorf("Read of a %d-byte payload = %v with %d bytes decoded, want it accepted", tc.size, err, len(got))
		}
	}
}

func TestReadRejectsShortInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"empty", nil},
		{"partial header", []byte{0, 0}},
		{"payload shorter than its header", ttFrame(10, `"abc"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			if err := readFrame(bytes.NewReader(tc.input), &got); err == nil {
				t.Errorf("readFrame(%q) = nil with %q decoded, want an error", tc.input, got)
			}
		})
	}
}
