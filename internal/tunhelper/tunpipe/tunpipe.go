// Package tunpipe carries the packets of a TUN device over a connection: Pump relays them between a wgtun.Device and the conn, and a Device at the other end of the conn is the wgtun.Device they come out of.
//
// Each packet is a frame: its length, as a big-endian uint32, then its bytes. A frame whose length has controlFlag set is a control message instead,
// a request of Device.Control or the answer of Pump's control to it, whose bytes start with the big-endian uint32 sequence number that ties the two together.
package tunpipe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// packetMax bounds the payload of a packet frame.
const packetMax = 65535

// batchSize is how many packets a Device takes per Read; a batch written to it, or pumped from a device, costs one write of the conn.
const batchSize = 32

// pumpOffset is the headroom Pump keeps in front of each packet, enough for a Linux TUN's virtio-net header.
const pumpOffset = 16

// controlFlag marks the length of a control frame, which no packet's length, at most packetMax, has.
const controlFlag = 1 << 31

// controlMax bounds the bytes of a control frame, its sequence number included.
const controlMax = 16 << 20

var _ wgtun.Device = (*Device)(nil)

// Device is a wgtun.Device whose packets travel as frames over a connection, to a Pump at its other end.
type Device struct {
	conn   net.Conn
	r      *bufio.Reader
	wmu    sync.Mutex
	w      *bufio.Writer
	name   string
	mtu    int
	events chan wgtun.Event
	once   sync.Once
	// closed tells Read and Write that their failure is the device's own Close.
	closed atomic.Bool
	// done is closed by Close, to end a Control waiting for its answer.
	done chan struct{}

	// reading holds a token while no one reads the conn: Read takes it, and so does a Control that has to read its answer itself.
	reading chan struct{}
	// pending holds the packets a Control read while it waited for its answer, which Read returns first; reading guards it.
	pending [][]byte
	// cmu makes one Control at a time; seq numbers them.
	cmu sync.Mutex
	seq uint32
	// answers carries the control answer Read comes across to the Control waiting for it.
	answers chan []byte
	// Exited, when set, is closed once the process at the other end of the conn has exited; Close waits for it, for ExitTimeout at most.
	Exited <-chan struct{}
	// ExitTimeout bounds that wait.
	ExitTimeout time.Duration
}

// New returns a Device of that name and MTU whose packets travel over conn, already up.
func New(conn net.Conn, name string, mtu int) *Device {
	events := make(chan wgtun.Event, 1)
	events <- wgtun.EventUp
	reading := make(chan struct{}, 1)
	reading <- struct{}{}
	return &Device{
		conn:    conn,
		r:       bufio.NewReaderSize(conn, 4+packetMax),
		w:       bufio.NewWriterSize(conn, 4+packetMax),
		name:    name,
		mtu:     mtu,
		events:  events,
		done:    make(chan struct{}),
		reading: reading,
		answers: make(chan []byte, 1),
	}
}

func (d *Device) File() *os.File { return nil }

func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-d.reading
	defer func() { d.reading <- struct{}{} }()
	if len(d.pending) > 0 {
		count := 0
		for ; count < len(bufs) && len(d.pending) > 0; count++ {
			p := d.pending[0]
			if len(p) > len(bufs[count])-offset {
				return count, fmt.Errorf("tun: packet of %d bytes exceeds the %d-byte buffer", len(p), len(bufs[count])-offset)
			}
			sizes[count] = copy(bufs[count][offset:], p)
			d.pending = d.pending[1:]
		}
		return count, nil
	}
	n, err := d.readPacket(bufs[0][offset:])
	if err != nil {
		return 0, d.closedErr(err)
	}
	sizes[0] = n
	// The packets already buffered whole come along without another read of the conn.
	count := 1
	for ; count < len(bufs) && buffered(d.r); count++ {
		if n, err = d.readPacket(bufs[count][offset:]); err != nil {
			return count, d.closedErr(err)
		}
		sizes[count] = n
	}
	return count, nil
}

// readPacket reads the next packet into buf, handing the control answers before it to the Control waiting for them; the caller holds reading.
func (d *Device) readPacket(buf []byte) (int, error) {
	for {
		n, control, err := readFrame(d.r, buf)
		if err != nil || control == nil {
			return n, err
		}
		d.answer(control)
	}
}

// answer hands a control answer to the Control waiting for it, in place of one no Control took, which is stale.
func (d *Device) answer(control []byte) {
	for {
		select {
		case d.answers <- control:
			return
		default:
		}
		select {
		case <-d.answers:
		default:
		}
	}
}

// Control sends req to the control of the Pump at the other end of the conn and returns its answer.
// The answer comes with the packets: while a Read is in progress, as Serve keeps one, Read hands it over, and ctx bounds the wait;
// otherwise Control reads the conn itself until the answer comes, keeping the packets before it for the next Read, and only Close ends that wait.
func (d *Device) Control(ctx context.Context, req []byte) ([]byte, error) {
	if len(req)+4 > controlMax {
		return nil, fmt.Errorf("tun: control message of %d bytes exceeds %d", len(req), controlMax-4)
	}
	d.cmu.Lock()
	defer d.cmu.Unlock()
	d.seq++
	seq := d.seq
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(req)), seq)
	frame = append(frame, req...)
	d.wmu.Lock()
	err := writeFrame(d.w, controlFlag, frame)
	if err == nil {
		err = d.w.Flush()
	}
	d.wmu.Unlock()
	if err != nil {
		return nil, d.closedErr(err)
	}
	for {
		select {
		case a := <-d.answers:
			if ans, ok := answerOf(a, seq); ok {
				return ans, nil
			}
		case <-d.reading:
			ans, err := d.readAnswer(seq)
			d.reading <- struct{}{}
			if err != nil || ans != nil {
				return ans, err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-d.done:
			return nil, os.ErrClosed
		}
	}
}

// readAnswer reads the conn, holding reading, until the answer of seq, keeping the packets before it for Read; an answer a Read took already ends it with nil.
func (d *Device) readAnswer(seq uint32) ([]byte, error) {
	select {
	case a := <-d.answers:
		if ans, ok := answerOf(a, seq); ok {
			return ans, nil
		}
	default:
	}
	buf := make([]byte, packetMax)
	for {
		n, control, err := readFrame(d.r, buf)
		if err != nil {
			return nil, d.closedErr(err)
		}
		if control == nil {
			d.pending = append(d.pending, slices.Clone(buf[:n]))
			continue
		}
		if ans, ok := answerOf(control, seq); ok {
			return ans, nil
		}
	}
}

// answerOf returns the bytes of the control frame a past its sequence number, if that is seq.
func answerOf(a []byte, seq uint32) ([]byte, bool) {
	if len(a) < 4 || binary.BigEndian.Uint32(a) != seq {
		return nil, false
	}
	return a[4:], true
}

// buffered reports whether r holds a whole packet frame, so that reading it cannot block; a control frame, or one too large to be a packet, is left for the next read.
func buffered(r *bufio.Reader) bool {
	if r.Buffered() < 4 {
		return false
	}
	size, _ := r.Peek(4)
	n := binary.BigEndian.Uint32(size)
	return n <= packetMax && r.Buffered()-4 >= int(n)
}

func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	for _, b := range bufs {
		if err := writePacket(d.w, b[offset:]); err != nil {
			return 0, d.closedErr(err)
		}
	}
	if err := d.w.Flush(); err != nil {
		return 0, d.closedErr(err)
	}
	return len(bufs), nil
}

// closedErr returns os.ErrClosed, as a native device does, in place of the err of a Read or Write that failed once the device was closed.
func (d *Device) closedErr(err error) error {
	if d.closed.Load() {
		return os.ErrClosed
	}
	return err
}

func (d *Device) MTU() (int, error)          { return d.mtu, nil }
func (d *Device) Name() (string, error)      { return d.name, nil }
func (d *Device) Events() <-chan wgtun.Event { return d.events }
func (d *Device) BatchSize() int             { return batchSize }

func (d *Device) Close() error {
	var err error
	d.once.Do(func() {
		d.closed.Store(true)
		close(d.events)
		close(d.done)
		err = d.conn.Close()
		if d.Exited == nil {
			return
		}
		timer := time.NewTimer(d.ExitTimeout)
		defer timer.Stop()
		select {
		case <-d.Exited:
		case <-timer.C:
		}
	})
	return err
}

// writePacket writes p's frame to w; its length goes through w's own buffer, so a packet costs no allocation.
func writePacket(w *bufio.Writer, p []byte) error {
	if len(p) > packetMax {
		return fmt.Errorf("tun: packet of %d bytes exceeds %d", len(p), packetMax)
	}
	return writeFrame(w, 0, p)
}

// writeFrame writes the frame of p, its length with flag, to w.
func writeFrame(w *bufio.Writer, flag uint32, p []byte) error {
	if _, err := w.Write(binary.BigEndian.AppendUint32(w.AvailableBuffer(), flag|uint32(len(p)))); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

// readPacket reads a packet frame from r into buf, failing at a control frame.
func readPacket(r *bufio.Reader, buf []byte) (int, error) {
	n, control, err := readFrame(r, buf)
	if err == nil && control != nil {
		err = errors.New("tun: control frame where a packet was expected")
	}
	return n, err
}

// readFrame reads a frame from r: a packet into buf, or the bytes of a control frame, which it returns in a slice of their own.
// Its length is peeked from r's own buffer, so a packet costs no allocation.
// Like io.ReadFull, it returns io.EOF for a conn ended between frames and io.ErrUnexpectedEOF for one ended within a frame's length.
func readFrame(r *bufio.Reader, buf []byte) (n int, control []byte, err error) {
	size, err := r.Peek(4)
	if err != nil {
		if err == io.EOF && len(size) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(size)
	r.Discard(4)
	if length&controlFlag != 0 {
		length &^= controlFlag
		if length > controlMax {
			return 0, nil, fmt.Errorf("tun: control frame of %d bytes exceeds %d", length, controlMax)
		}
		control = make([]byte, length)
		if _, err := io.ReadFull(r, control); err != nil {
			return 0, nil, err
		}
		return 0, control, nil
	}
	if length > packetMax {
		return 0, nil, fmt.Errorf("tun: packet frame of %d bytes exceeds %d", length, packetMax)
	}
	if int(length) > len(buf) {
		return 0, nil, fmt.Errorf("tun: packet of %d bytes exceeds the %d-byte buffer", length, len(buf))
	}
	n, err = io.ReadFull(r, buf[:length])
	return n, nil, err
}

// Pump relays packets between dev and conn until either fails, then closes conn and returns the first error; the caller closes dev.
// It answers each control message of the Device at the other end with what control returns for it, nil answering with nothing; the packets from the conn wait meanwhile.
func Pump(dev wgtun.Device, conn net.Conn, control func(req []byte) []byte) error {
	errc := make(chan error, 2)
	// wmu guards w, which the packets from dev and the control answers share.
	var wmu sync.Mutex
	w := bufio.NewWriterSize(conn, 4+packetMax)
	go func() {
		bufs := make([][]byte, dev.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, pumpOffset+packetMax)
		}
		sizes := make([]int, len(bufs))
		for {
			n, err := dev.Read(bufs, sizes, pumpOffset)
			wmu.Lock()
			for i := range n {
				if err := writePacket(w, bufs[i][pumpOffset:pumpOffset+sizes[i]]); err != nil {
					wmu.Unlock()
					errc <- err
					return
				}
			}
			if ferr := w.Flush(); ferr != nil {
				err = ferr
			}
			wmu.Unlock()
			// ErrTooManySegments comes with the segments that fit; only the rest of the GSO packet is lost.
			if err != nil && !errors.Is(err, wgtun.ErrTooManySegments) {
				errc <- err
				return
			}
		}
	}()
	go func() {
		// The packets already buffered whole are written along with the first, in one Write of the device.
		bufs := make([][]byte, dev.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, pumpOffset+packetMax)
		}
		batch := make([][]byte, 0, len(bufs))
		r := bufio.NewReaderSize(conn, 4+packetMax)
		for {
			batch = batch[:0]
			var err error
			for len(batch) == 0 || len(batch) < len(bufs) && buffered(r) {
				n, req, ferr := readFrame(r, bufs[len(batch)][pumpOffset:])
				if ferr != nil {
					err = ferr
					break
				}
				if req != nil {
					if err = answerControl(&wmu, w, control, req); err != nil {
						break
					}
					// The answer may have been all the Device waited for: what is batched goes to dev before the conn is read again.
					if len(batch) > 0 {
						break
					}
					continue
				}
				batch = append(batch, bufs[len(batch)][:pumpOffset+n])
			}
			// The packets read before a failure still reach the device.
			if len(batch) > 0 {
				if _, werr := dev.Write(batch, pumpOffset); err == nil {
					err = werr
				}
			}
			if err != nil {
				errc <- err
				return
			}
		}
	}()
	err := <-errc
	conn.Close()
	return err
}

// answerControl writes to w the answer of control to the control frame req, under its sequence number.
func answerControl(wmu *sync.Mutex, w *bufio.Writer, control func([]byte) []byte, req []byte) error {
	if len(req) < 4 {
		return errors.New("tun: control frame without a sequence number")
	}
	var ans []byte
	if control != nil {
		ans = control(req[4:])
	}
	if len(ans)+4 > controlMax {
		ans = nil
	}
	frame := append(slices.Clip(req[:4]), ans...)
	wmu.Lock()
	defer wmu.Unlock()
	if err := writeFrame(w, controlFlag, frame); err != nil {
		return err
	}
	return w.Flush()
}
