package stack

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"

	"github.com/wzshiming/netflow"
)

// refuseFamilies are, per IP family, a target the client dials.
var refuseFamilies = []struct {
	name   string
	target string
}{
	{"ipv4", "10.0.0.9:443"},
	{"ipv6", "[fd00::9]:443"},
}

func TestTCPFlowDropAnswersNothing(t *testing.T) {
	for _, fam := range refuseFamilies {
		t.Run(fam.name, func(t *testing.T) {
			env := testServeMux(t, func(m *netflow.ServeMux) {
				m.Handle("tcp", "", netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
					f.(netflow.TCPFlow).Drop()
				}))
			})
			ctx, cancel := context.WithTimeout(env.alive, testSilence)
			defer cancel()
			conn, err := env.client.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(fam.target))
			if err == nil {
				conn.Close()
			}
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) || err == nil || strings.Contains(err.Error(), (&tcpip.ErrConnectionRefused{}).String()) {
				t.Fatalf("client dial %s = %v, want no answer until the dial times out", fam.target, err)
			}
			if n := env.dev.unreachable.Load(); n != 0 {
				t.Fatalf("Serve wrote %d ICMP destination unreachable for a dropped flow, want none", n)
			}
		})
	}
}

func TestTCPFlowRejectICMPRefusesTheDial(t *testing.T) {
	for _, fam := range refuseFamilies {
		for _, tt := range []struct {
			code netflow.UnreachableCode
			want tcpip.Error
		}{
			{netflow.PortUnreachable, &tcpip.ErrConnectionRefused{}},
			{netflow.HostUnreachable, &tcpip.ErrHostUnreachable{}},
			{netflow.NetUnreachable, &tcpip.ErrNetworkUnreachable{}},
		} {
			t.Run(fam.name+"/"+tt.code.String(), func(t *testing.T) {
				if fam.name == "ipv6" && tt.code == netflow.HostUnreachable {
					t.Skip("the client stack ignores an ICMPv6 address unreachable")
				}
				env := testServeMux(t, func(m *netflow.ServeMux) {
					m.Handle("tcp", "", netflow.RejectICMPHandler(netflow.Unreachable(tt.code)))
				})
				ctx, cancel := context.WithTimeout(env.alive, testWait)
				defer cancel()
				start := time.Now()
				conn, err := env.client.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(fam.target))
				if err == nil {
					conn.Close()
				}
				if err == nil || !strings.Contains(err.Error(), tt.want.String()) {
					t.Fatalf("client dial %s = %v after %v, want it to contain %q", fam.target, err, time.Since(start), tt.want)
				}
				if n := env.dev.unreachable.Load(); n == 0 {
					t.Fatal("Serve wrote no ICMP destination unreachable")
				}
			})
		}
	}
}

func TestUDPFlowRejectICMPRefusesTheClient(t *testing.T) {
	for _, target := range []string{"10.0.0.9:5353", "[fd00::9]:5353"} {
		t.Run(target, func(t *testing.T) {
			env := testServeMux(t, func(m *netflow.ServeMux) {
				m.Handle("udp", "", netflow.RejectICMPHandler(netflow.Unreachable(netflow.PortUnreachable)))
			})
			conn := env.dialUDP(t, target)
			testSend(t, conn, "query")
			err := testUDPError(t, env, conn, testWait)
			if want := (&tcpip.ErrConnectionRefused{}).String(); !strings.Contains(err.Error(), want) {
				t.Fatalf("client Read() error = %v, want %q from ICMP port unreachable", err, want)
			}
		})
	}
}

func TestUDPSessionWriteICMPToRefusesTheClient(t *testing.T) {
	for _, fam := range udpFamilies {
		t.Run(fam.name, func(t *testing.T) {
			wrote := make(chan error, 1)
			env, _ := udpSessionServe(t, func(ctx context.Context, f netflow.Flow) {
				conn, err := f.(netflow.UDPFlow).AcceptUDP()
				if err != nil {
					wrote <- err
					return
				}
				defer conn.Close()
				if _, _, err := conn.ReadFrom(make([]byte, 64)); err != nil {
					wrote <- err
					return
				}
				wrote <- conn.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), fam.first)
				// The session stays open until Serve ends, so the error reaches the client.
				<-ctx.Done()
			})
			conn := env.dialUDP(t, fam.first.String())
			testSend(t, conn, "query")
			if err := testReceive(t, wrote, "WriteICMPTo"); err != nil {
				t.Fatalf("WriteICMPTo(port unreachable, %v) = %v, want nil", fam.first, err)
			}
			err := testUDPError(t, env, conn, testWait)
			if want := (&tcpip.ErrConnectionRefused{}).String(); !strings.Contains(err.Error(), want) {
				t.Fatalf("client Read() error = %v, want %q from ICMP port unreachable", err, want)
			}
		})
	}
}

func TestUDPSessionWriteICMPToFromAnotherFamilyFails(t *testing.T) {
	wrote := make(chan error, 1)
	env, _ := udpSessionServe(t, func(_ context.Context, f netflow.Flow) {
		conn, err := f.(netflow.UDPFlow).AcceptUDP()
		if err != nil {
			wrote <- err
			return
		}
		defer conn.Close()
		wrote <- conn.WriteICMPTo(netflow.Unreachable(netflow.PortUnreachable), netip.MustParseAddrPort("[fd00::9]:5000"))
	})
	testSend(t, env.dialUDP(t, "10.0.0.9:5000"), "query")
	if err := testReceive(t, wrote, "WriteICMPTo"); err == nil {
		t.Fatal("WriteICMPTo from an IPv6 address to an IPv4 client = nil, want an error")
	}
	if n := env.dev.unreachable.Load(); n != 0 {
		t.Fatalf("Serve wrote %d ICMP destination unreachable, want none", n)
	}
}

func TestICMPFlowRejectICMPAndWriteICMPSendAnError(t *testing.T) {
	for _, fam := range []struct {
		name        string
		client, dst netip.Addr
	}{
		{"ipv4", testClient4, netip.MustParseAddr("10.0.0.9")},
		{"ipv6", testClient6, netip.MustParseAddr("fd00::9")},
	} {
		for _, accept := range []bool{false, true} {
			name := fam.name + "/RejectICMP"
			if accept {
				name = fam.name + "/WriteICMP"
			}
			t.Run(name, func(t *testing.T) {
				answered := make(chan error, 1)
				env := testServeMux(t, func(m *netflow.ServeMux) {
					m.Handle("icmp", "", netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
						// Each ping opens a session of its own, and the first one answered tells.
						select {
						case answered <- icmpAnswer(f, accept, netflow.Unreachable(netflow.HostUnreachable)):
						default:
						}
					}))
				})
				// Ping until the handler has answered, as the client may be slow to send its first echo request.
				for start := time.Now(); ; {
					if reply := testPing(t, env, fam.client, fam.dst, 200*time.Millisecond); reply != nil {
						t.Fatalf("ping %v got the echo reply %x, want none", fam.dst, reply)
					}
					select {
					case err := <-answered:
						if err != nil {
							t.Fatal(err)
						}
					default:
						if time.Since(start) > testWait {
							t.Fatalf("the icmp handler did not answer within %v", testWait)
						}
						continue
					}
					break
				}
				for start := time.Now(); env.dev.unreachable.Load() == 0; time.Sleep(10 * time.Millisecond) {
					if time.Since(start) > testWait {
						t.Fatal("Serve wrote no ICMP destination unreachable")
					}
				}
			})
		}
	}
}

// icmpAnswer refuses f with e, or with accept accepts it, reads an echo request and answers it with e.
func icmpAnswer(f netflow.Flow, accept bool, e netflow.ICMPError) error {
	if !accept {
		netflow.RejectICMP(f, e)
		return nil
	}
	conn, err := f.(netflow.ICMPFlow).AcceptICMP()
	if err != nil {
		return fmt.Errorf("AcceptICMP() = %w", err)
	}
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 64)); err != nil {
		return fmt.Errorf("Read() = %w", err)
	}
	if err := conn.WriteICMP(e); err != nil {
		return fmt.Errorf("WriteICMP(%v) = %w", e, err)
	}
	return nil
}

var _ netflow.ICMPConn = (*icmpConn)(nil)
