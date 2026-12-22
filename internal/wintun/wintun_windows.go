// Package wintun makes a wgtun.Device of a Wintun adapter's session.
package wintun

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"
	"unsafe"

	wt "github.com/wzshiming/wintun"
	"golang.org/x/sys/windows"

	"github.com/wzshiming/tun/internal/guid"
	"github.com/wzshiming/tun/internal/ring"
)

// DefaultRingCapacity is the size of each of the session's rings New takes for 0, 8 MiB.
const DefaultRingCapacity = 0x800000

// Device is a wgtun.Device over a Wintun adapter's session.
type Device struct {
	*ring.Device
	adapter *wt.Adapter
}

// GUID is the adapter's GUID of the name, fixed per name so Windows keeps one network profile for it and adapters of different names never share one.
func GUID(name string) windows.GUID {
	return windowsGUID(guid.FromName(name))
}

// windowsGUID is the windows.GUID of a UUID in the order of its text.
func windowsGUID(b [16]byte) windows.GUID {
	return windows.GUID{
		Data1: binary.BigEndian.Uint32(b[0:4]),
		Data2: binary.BigEndian.Uint16(b[4:6]),
		Data3: binary.BigEndian.Uint16(b[6:8]),
		Data4: [8]byte(b[8:16]),
	}
}

// New creates the adapter of that name, with its tunnel type that name too and its GUID id, in the order of its text, or GUID(name) if id is all zeros,
// or reuses the one of that name whatever its GUID, and starts a session on it whose rings are of ringCapacity bytes each, DefaultRingCapacity for 0.
func New(name string, mtu, ringCapacity int, id [16]byte) (*Device, error) {
	if ringCapacity == 0 {
		ringCapacity = DefaultRingCapacity
	}
	g := GUID(name)
	if id != ([16]byte{}) {
		g = windowsGUID(id)
	}
	adapter, err := wt.CreateAdapter(name, name, &g)
	if err != nil {
		return nil, err
	}
	session, err := adapter.StartSession(uint32(ringCapacity))
	if err != nil {
		adapter.Close()
		return nil, err
	}
	r := &sessionRing{adapter: adapter, session: session, readWait: session.ReadWaitEvent()}
	return &Device{Device: ring.New(r, name, mtu), adapter: adapter}, nil
}

// LUID returns the adapter's LUID, or 0 once closed.
func (d *Device) LUID() uint64 {
	var luid uint64
	d.WhileOpen(func() { luid = d.adapter.LUID() })
	return luid
}

// sessionRing is a ring.Ring over a Wintun session; End also closes the adapter.
type sessionRing struct {
	adapter  *wt.Adapter
	session  *wt.Session
	readWait windows.Handle
	// first is the packet of the send ring at the lowest address so far: the ring's first, as a session starts there.
	first atomic.Pointer[byte]
}

// ringErr maps the Wintun error codes to the ring.Ring errors.
func ringErr(err error) error {
	switch {
	case errors.Is(err, windows.ERROR_NO_MORE_ITEMS):
		return ring.ErrEmpty
	case errors.Is(err, windows.ERROR_BUFFER_OVERFLOW):
		return ring.ErrFull
	case errors.Is(err, windows.ERROR_HANDLE_EOF):
		return ring.ErrEnded
	}
	return err
}

func (r *sessionRing) Receive() ([]byte, error) {
	p, err := r.session.ReceivePacket()
	if err != nil {
		return nil, ringErr(err)
	}
	return p, nil
}

func (r *sessionRing) Release(p []byte) { r.session.ReleaseReceivePacket(p) }

func (r *sessionRing) Allocate(n int) ([]byte, error) {
	p, err := r.session.AllocateSendPacket(n)
	if err != nil {
		return nil, ringErr(err)
	}
	at := unsafe.SliceData(p)
	for {
		first := r.first.Load()
		if first != nil && uintptr(unsafe.Pointer(first)) <= uintptr(unsafe.Pointer(at)) || r.first.CompareAndSwap(first, at) {
			return p, nil
		}
	}
}

func (r *sessionRing) Send(p []byte) { r.session.SendPacket(p) }
func (r *sessionRing) Wait()         { windows.WaitForSingleObject(r.readWait, windows.INFINITE) }
func (r *sessionRing) Wake()         { windows.SetEvent(r.readWait) }

// End waits for the driver to be done with the send ring first. As the last packet comes back from Windows, Wintun 0.14.1 says so
// before it writes the ring's head, and ending the session unmaps the ring as soon as that is said, so ending it with packets
// still out can have the driver write to the unmapped ring, which stops the machine: bug check 0x50 in wintun.sys.
func (r *sessionRing) End() {
	if first := r.first.Load(); first != nil {
		waitDrained((*ringHeader)(unsafe.Pointer(uintptr(unsafe.Pointer(first))-packetOffset)), drainSettle, drainTimeout)
	}
	r.session.End()
	r.adapter.Close()
}

// ringHeader is the start of the driver's TUN_RING, which the first packet's TUN_PACKET, its size and then its data, follows.
type ringHeader struct {
	// head is where the driver is done up to, and tail where the packets sent end, equal once it is done with them all; an ended ring's head is all ones.
	head, tail uint32
	alertable  int32
}

// packetOffset is where the data of a ring's first packet starts.
const packetOffset = unsafe.Sizeof(ringHeader{}) + unsafe.Sizeof(uint32(0))

const (
	// drainSettle is how long a ring has to stay drained: the driver writes the head outside its lock, so the write of an earlier packet can follow that of the last.
	drainSettle = 10 * time.Millisecond
	// drainTimeout bounds how long End waits for packets Windows holds on to, or for a head that such a late write left behind, which none corrects.
	drainTimeout = 5 * time.Second
)

// waitDrained waits until the driver has been done with every packet of the ring for settle, or has ended the ring, reporting whether it was within timeout.
func waitDrained(r *ringHeader, settle, timeout time.Duration) bool {
	start := time.Now()
	since := start
	for {
		head, now := atomic.LoadUint32(&r.head), time.Now()
		switch {
		case head == ^uint32(0):
			return true
		case head != atomic.LoadUint32(&r.tail):
			since = now
		case now.Sub(since) >= settle:
			return true
		}
		if now.Sub(start) >= timeout {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}
