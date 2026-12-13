package stack

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
)

// testSink accepts every flow and discards what it reads, so a benchmark measures one direction.
var testSink = netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
	if conn, err := f.Accept(); err == nil {
		io.Copy(io.Discard, conn)
	}
})

// testSource accepts every flow and writes to it until its conn fails.
var testSource = netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
	conn, err := f.Accept()
	if err != nil {
		return
	}
	buf := make([]byte, 32<<10)
	for {
		if _, err := conn.Write(buf); err != nil {
			return
		}
	}
})

// BenchmarkTCPUpload measures the bytes a client sends through Serve to a handler on one TCP connection.
func BenchmarkTCPUpload(b *testing.B) {
	env := testServeWith(b, Options{}, testSink)
	conn := env.dialTCP(b, "192.0.2.1:80")
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	buf := make([]byte, 32<<10)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := conn.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkTCPDownload measures the bytes a handler sends through Serve to a client on one TCP connection.
func BenchmarkTCPDownload(b *testing.B) {
	env := testServeWith(b, Options{}, testSource)
	conn := env.dialTCP(b, "192.0.2.1:80")
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	buf := make([]byte, 32<<10)
	b.SetBytes(int64(len(buf)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := io.ReadFull(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkUDPEcho measures round trips of small datagrams through Serve to an echoing handler, whose replies take the reply path of a UDP session.
func BenchmarkUDPEcho(b *testing.B) {
	env := testServeWith(b, Options{}, testEcho)
	conn := env.dialUDP(b, "192.0.2.1:53")
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	const window = 32
	msg := make([]byte, 64)
	got := make([]byte, 2048)
	b.SetBytes(int64(len(msg)))
	b.ReportAllocs()
	// A window of datagrams in flight keeps the pipeline busy; each one answered sends the next.
	for range window {
		conn.Write(msg)
	}
	for b.Loop() {
		if _, err := conn.Read(got); err != nil {
			b.Fatal(err)
		}
		conn.Write(msg)
	}
}

// BenchmarkTCPUploadFlows measures the bytes clients send through Serve to a handler over several TCP connections at once, sharing b.N writes between them.
func BenchmarkTCPUploadFlows(b *testing.B) {
	for _, flows := range []int{1, 4, 16} {
		b.Run(fmt.Sprintf("flows=%d", flows), func(b *testing.B) {
			env := testServeWith(b, Options{}, testSink)
			conns := make([]net.Conn, flows)
			for i := range conns {
				conns[i] = env.dialTCP(b, fmt.Sprintf("192.0.2.1:%d", 80+i))
				defer conns[i].Close()
				conns[i].SetDeadline(time.Now().Add(time.Minute))
			}
			const size = 32 << 10
			b.SetBytes(size)
			b.ReportAllocs()
			var left atomic.Int64
			left.Store(int64(b.N))
			b.ResetTimer()
			var wg sync.WaitGroup
			for _, conn := range conns {
				wg.Go(func() {
					buf := make([]byte, size)
					for left.Add(-1) >= 0 {
						if _, err := conn.Write(buf); err != nil {
							b.Error(err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}
