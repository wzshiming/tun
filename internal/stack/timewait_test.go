package stack

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/wzshiming/netflow"
)

// A client's system takes a port again soon after a connection the server closed first, whose TIME-WAIT is the server's.
func TestTCPClientPortIsTakenAgainInTimeWait(t *testing.T) {
	for _, target := range []string{"10.0.0.9:443", "[fd00::9]:443"} {
		for name, seq := range map[string]uint32{"newer sequence": 1 << 31, "older sequence": 0} {
			t.Run(target+" "+name, func(t *testing.T) {
				clients := make(chan netip.AddrPort, 16)
				// The TIME-WAIT of StackMixed and StackSystem is the system's.
				env := testServeWith(t, Options{Stack: StackGVisor}, netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
					clients <- netip.MustParseAddrPort(f.Client().String())
					if conn, err := netflow.Accept(f); err == nil {
						conn.Close()
					}
				}))
				conn := env.dialTCP(t, target)
				if _, err := io.ReadAll(conn); err != nil {
					t.Fatal(err)
				}
				conn.Close()
				client := testReceive(t, clients, "the first flow")
				last := env.dev.lastSeq.Load()

				syn := testTransport(header.TCPProtocolNumber, client, netip.MustParseAddrPort(target), nil)
				segment := header.TCP(syn[len(syn)-header.TCPMinimumSize:])
				// The sequence number is on either side of the first connection's, whichever that was, half the numbers apart.
				segment.SetSequenceNumber(last + 1<<30 + seq)
				segment.SetAckNumber(0)
				segment.SetFlags(uint8(header.TCPFlagSyn))
				testChecksum(syn, false)
				resend := time.NewTicker(200 * time.Millisecond)
				defer resend.Stop()
				for deadline := time.After(testWait / 2); ; {
					env.dev.inject(syn)
					select {
					case got := <-clients:
						if got != client {
							t.Fatalf("a flow of %v, want %v", got, client)
						}
						return
					case <-resend.C:
					case <-deadline:
						t.Fatalf("the SYN of a new connection from %v got no flow", client)
					}
				}
			})
		}
	}
}
