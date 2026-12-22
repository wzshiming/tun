package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowlog"
)

// logBuffer is what a test's Options.Logger writes to.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) logger() *log.Logger { return log.New(b, "", 0) }

// lines returns the lines logged so far.
func (b *logBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(b.buf.String(), "\n"), "\n")
}

// line waits for the nth line and returns it.
func (b *logBuffer) line(t *testing.T, n int) string {
	t.Helper()
	for limit := time.Now().Add(testWait); ; time.Sleep(5 * time.Millisecond) {
		if lines := b.lines(); len(lines) > n {
			return lines[n]
		}
		if time.Now().After(limit) {
			t.Fatalf("the log has %d lines %q after %v, want line %d", len(b.lines()), b.lines(), testWait, n+1)
		}
	}
}

func TestLoggerReportsATCPFlowRejectedAsUnanswered(t *testing.T) {
	var logged logBuffer
	release := make(chan struct{})
	env := testServeWith(t, Options{AnswerTimeout: testAnswerTimeout, Logger: logged.logger()}, netflow.HandlerFunc(func(context.Context, netflow.Flow) {
		<-release
	}))
	t.Cleanup(func() { close(release) })
	answerDialRefused(t, env)
	line := logged.line(t, 0)
	for _, want := range []string{testClient4.String() + ":", "-> tcp 10.0.0.9:443", "rejected", testAnswerTimeout.String()} {
		if !strings.Contains(line, want) {
			t.Errorf("log of a TCP flow rejected as unanswered = %q, want it to contain %q", line, want)
		}
	}
}

func TestLoggerSaysNothingOfAFlowItsHandlerAnswers(t *testing.T) {
	var logged logBuffer
	env := testServe(t, Options{AnswerTimeout: testAnswerTimeout, Logger: logged.logger()})
	conn := env.dialTCP(t, "10.0.0.9:443")
	testDeliver(t, conn, conn, "ping")
	time.Sleep(testAnswerTimeout + 200*time.Millisecond)
	testDeliver(t, conn, conn, "pong")
	conn.Close()
	if lines := logged.lines(); len(lines) != 0 {
		t.Fatalf("log of a TCP flow answered and echoed past AnswerTimeout = %q, want nothing", lines)
	}
}

func TestLoggerReportsAUDPSessionEndedForTheLimit(t *testing.T) {
	var logged logBuffer
	events := make(chan udpLimitEvent, 16)
	env := testServeWith(t, Options{MaxUDPSessions: 1, Logger: logged.logger()}, netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		buf := make([]byte, 2048)
		for {
			n, _, err := conn.(net.PacketConn).ReadFrom(buf)
			events <- udpLimitEvent{client: f.Client(), payload: string(buf[:n]), err: err}
			if err != nil {
				return
			}
		}
	}))
	a, b := env.listenUDP(t, testClient4), env.listenUDP(t, testClient4)
	udpLimitSend(t, events, a, "a1")
	if lines := logged.lines(); len(lines) != 0 {
		t.Fatalf("log of one UDP session under MaxUDPSessions 1 = %q, want nothing", lines)
	}
	testSendTo(t, b, []byte("b1"), udpLimitTarget)
	line := logged.line(t, 0)
	for _, want := range []string{b.LocalAddr().String(), "-> udp " + udpLimitTarget.String(), "the 1 live at once", "ended"} {
		if !strings.Contains(line, want) {
			t.Errorf("log of a UDP session one more than MaxUDPSessions 1 = %q, want it to contain %q", line, want)
		}
	}
}

// writeFailDevice is a device whose every Write fails with err while it is set.
type writeFailDevice struct {
	tun.Device
	err    atomic.Pointer[error]
	writes chan int
}

func (d *writeFailDevice) BatchSize() int { return 1 }

func (d *writeFailDevice) Write(bufs [][]byte, _ int) (int, error) {
	defer func() { d.writes <- len(bufs) }()
	if err := d.err.Load(); err != nil {
		return 0, *err
	}
	return len(bufs), nil
}

func TestLoggerReportsOnceTheDeviceWritesThatFailInARow(t *testing.T) {
	var logged logBuffer
	dev := &writeFailDevice{writes: make(chan int)}
	ep := channel.New(16, testMTU, "")
	defer ep.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		writePackets(ctx, dev, nil, ep, func() {}, testWrite(dev), Options{Logger: logged.logger()}.logf)
	}()
	defer func() {
		cancel()
		<-done
	}()
	// write has the stack send one packet and waits for the device to have been asked to write it.
	write := func() {
		t.Helper()
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{0x45, 0, 0, 20})})
		defer pkt.DecRef()
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		if n, err := ep.WritePackets(pkts); n != 1 || err != nil {
			t.Fatalf("queueing a packet for the device = %d, %v, want 1", n, err)
		}
		testReceive(t, dev.writes, "the device write of a queued packet")
	}
	fail := func(err error) {
		if err == nil {
			dev.err.Store(nil)
		} else {
			dev.err.Store(&err)
		}
	}

	write()
	fail(errors.New("no buffer space"))
	write()
	write()
	fail(nil)
	write()
	fail(os.ErrInvalid)
	write()
	// One more write lets the pump finish logging the one before.
	fail(nil)
	write()

	lines := logged.lines()
	if len(lines) != 2 {
		t.Fatalf("log of two runs of failed device writes = %q, want one line for each run", lines)
	}
	if !strings.Contains(lines[0], "no buffer space") || !strings.Contains(lines[0], "failed to write 1 packets") {
		t.Errorf("log of the first failed write = %q, want its error and its 1 packet", lines[0])
	}
	if !strings.Contains(lines[1], os.ErrInvalid.Error()) {
		t.Errorf("log of the write that failed after one that did not = %q, want %q", lines[1], os.ErrInvalid)
	}
}

func TestLoggerSaysNothingOfAWriteThatFailsOnceServeIsStopping(t *testing.T) {
	var logged logBuffer
	dev := &writeFailDevice{writes: make(chan int, 1)}
	closed := error(os.ErrClosed)
	dev.err.Store(&closed)
	ep := channel.New(16, testMTU, "")
	defer ep.Close()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{0x45, 0, 0, 20})})
	defer pkt.DecRef()
	var pkts stack.PacketBufferList
	pkts.PushBack(pkt)
	ep.WritePackets(pkts)
	// The context that ends once the packet is being written is how Serve stops: it closes the device under the write.
	ctx, cancel := context.WithCancel(context.Background())
	stopping := &cancelOnWrite{writeFailDevice: dev, cancel: cancel}
	writePackets(ctx, stopping, nil, ep, func() {}, testWrite(stopping), Options{Logger: logged.logger()}.logf)
	if lines := logged.lines(); len(lines) != 0 {
		t.Fatalf("log of a device write that failed as Serve stopped = %q, want nothing", lines)
	}
}

// cancelOnWrite ends a context before its device's Write fails.
type cancelOnWrite struct {
	*writeFailDevice
	cancel context.CancelFunc
}

func (d *cancelOnWrite) Write(bufs [][]byte, offset int) (int, error) {
	d.cancel()
	return d.writeFailDevice.Write(bufs, offset)
}

func TestOptionsLogfTakesAnyLogger(t *testing.T) {
	var lines []string
	Options{Logger: flowlog.LoggerFunc(func(v ...any) { lines = append(lines, fmt.Sprint(v...)) })}.logf("%d flows", 3)
	if len(lines) != 1 || lines[0] != "3 flows" {
		t.Fatalf("a LoggerFunc got %q, want [\"3 flows\"]", lines)
	}
}

func TestOptionsLogfLogsWithTheDefaultForNil(t *testing.T) {
	var logged bytes.Buffer
	defer func(w io.Writer, flags int, prefix string) {
		log.SetOutput(w)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	}(log.Writer(), log.Flags(), log.Prefix())
	log.SetOutput(&logged)
	log.SetFlags(0)
	log.SetPrefix("")
	// Both a nil Logger and a nil *log.Logger, which would panic if called, log with log.Default.
	Options{}.logf("nil")
	Options{Logger: (*log.Logger)(nil)}.logf("nil *log.Logger")
	if got, want := logged.String(), "nil\nnil *log.Logger\n"; got != want {
		t.Fatalf("log.Default got %q, want %q", got, want)
	}
}
