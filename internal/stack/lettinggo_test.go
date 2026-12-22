package stack

import (
	"context"
	"io"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/wzshiming/netflow"
)

// TestTCPConnLetsGoOfWhatWasWritten checks that a connection left idle does not keep the buffer last written to it.
func TestTCPConnLetsGoOfWhatWasWritten(t *testing.T) {
	const size = 256 << 10
	wrote := make(chan weak.Pointer[[size]byte], 1)
	env := testServeWith(t, Options{Stack: StackGVisor}, netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		conn, err := netflow.Accept(f)
		if err != nil {
			return
		}
		func() {
			buf := new([size]byte)
			conn.Write(buf[:])
			wrote <- weak.Make(buf)
		}()
		<-ctx.Done()
		runtime.KeepAlive(conn)
	}))
	conn := env.dialTCP(t, "192.0.2.1:80")
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(testWait))
	if _, err := io.ReadFull(conn, make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	buf := <-wrote
	for deadline := time.Now().Add(testWait); buf.Value() != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the idle connection still holds the buffer written to it")
		}
		runtime.GC()
	}
}
