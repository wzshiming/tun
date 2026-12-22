package device

import (
	"net"
	"os"
	"slices"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// ttSocketDevice is a device whose File is a datagram socket, as that of a utun is.
type ttSocketDevice struct {
	wgtun.Device
	file *os.File
}

func (d ttSocketDevice) File() *os.File { return d.file }
func (d ttSocketDevice) Close() error   { return d.file.Close() }

// ttBatchTUN returns a batchTUN that reads what is written to the conn it returns, each datagram a packet behind its family.
func ttBatchTUN(t *testing.T) (wgtun.Device, net.Conn) {
	t.Helper()
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	file, err := receiver.File()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := newBatchTUN(ttSocketDevice{file: file})
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	sender, err := net.Dial("udp4", receiver.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.Close() })
	return dev, sender
}

func TestBatchTUNReadsTheQueuedPacketsAtOnce(t *testing.T) {
	dev, sender := ttBatchTUN(t)
	const offset = 16
	bufs, sizes := make([][]byte, dev.BatchSize()), make([]int, dev.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+2000)
	}
	// The second round reads into the messages of the first.
	for _, want := range [][]string{{"one", "", "three", string(make([]byte, 1500))}, {"again"}} {
		for _, packet := range want {
			if _, err := sender.Write(append([]byte{0, 0, 0, 2}, packet...)); err != nil {
				t.Fatal(err)
			}
		}
		var got []string
		reads := 0
		for len(got) < len(want) {
			n, err := dev.Read(bufs, sizes, offset)
			if err != nil {
				t.Fatal(err)
			}
			reads++
			for i := range n {
				got = append(got, string(bufs[i][offset:offset+sizes[i]]))
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("read %q, want %q", got, want)
		}
		if reads != 1 {
			t.Errorf("%d queued packets took %d reads, want 1", len(want), reads)
		}
	}
}

func TestBatchTUNReadWaitsUntilClose(t *testing.T) {
	dev, _ := ttBatchTUN(t)
	failed := make(chan error, 1)
	go func() {
		_, err := dev.Read([][]byte{make([]byte, 64)}, make([]int, 1), 16)
		failed <- err
	}()
	select {
	case err := <-failed:
		t.Fatalf("Read returned %v with no packet, want it to wait", err)
	case <-time.After(50 * time.Millisecond):
	}
	dev.Close()
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("Read of a closed device succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read still waits after Close")
	}
}

func TestPendingPacketsFitTheReceiveBuffer(t *testing.T) {
	for _, tt := range []struct{ size, want int }{{0, 1}, {512 << 10, 7}, {4 << 20, 63}, {64 << 20, batchSize}} {
		if got := pendingPackets(tt.size); got != tt.want {
			t.Errorf("pendingPackets(%d) = %d, want %d", tt.size, got, tt.want)
		}
	}
}
