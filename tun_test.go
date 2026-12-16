package tun

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/stack"
	"github.com/wzshiming/tun/internal/unrouted"
)

// TestDefaultConfigIsValid checks that DefaultConfig opens as it is, that it leaves only the destinations of DefaultExclude to the existing routes, private networks captured,
// and that it captures the NAT64 prefix within them.
func TestDefaultConfigIsValid(t *testing.T) {
	cfg := DefaultConfig()
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(DefaultConfig()) = %v", err)
	}
	if want := DefaultRoutes(cfg.Addresses).Prefixes(); !slices.Equal(cfg.Routes, want) {
		t.Errorf("DefaultConfig().Routes = %v, want DefaultRoutes of its addresses, %v", cfg.Routes, want)
	}
	private := netip.MustParseAddr("10.1.2.3")
	if !netconf.CaptureRoutes(toNetconf(cfg)).Contains(private) {
		t.Errorf("CaptureRoutes(DefaultConfig()) leaves %v, a private address the default route would take, uncaptured", private)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	if netconf.CaptureRoutes(toNetconf(cfg)).Contains(loopback) {
		t.Errorf("CaptureRoutes(DefaultConfig()) captures %v", loopback)
	}
	nat64 := netip.MustParseAddr("64:ff9b::c000:201")
	if !netconf.CaptureRoutes(toNetconf(cfg)).Contains(nat64) {
		t.Errorf("CaptureRoutes(DefaultConfig()) leaves %v, an IPv4 host behind NAT64, uncaptured", nat64)
	}
}

// DefaultRoutes keeps to the families of the addresses, so that a Config of one family with them is valid.
func TestDefaultRoutesKeepToTheFamiliesOfTheAddresses(t *testing.T) {
	for _, address := range []string{"198.18.0.1/30", "fd00:6a77:7761::1/64"} {
		cfg := DefaultConfig()
		cfg.Addresses = []netip.Prefix{netip.MustParsePrefix(address)}
		cfg.Routes = DefaultRoutes(cfg.Addresses).Prefixes()
		if err := Validate(cfg); err != nil {
			t.Errorf("Validate of %v with its DefaultRoutes = %v", address, err)
		}
	}
}

// DefaultExclude is the blocks no route reaches less NAT64, merged.
func TestDefaultExcludeIsTheUnroutedBlocksLessNAT64(t *testing.T) {
	exclude := DefaultExclude()
	if want := netset.PrefixesOf(unrouted.Prefixes()...).Difference(netset.PrefixesOf(unrouted.NAT64()...)); !exclude.Equal(want) {
		t.Errorf("DefaultExclude() = %v, want %v", exclude, want)
	}
	for _, s := range []string{"127.0.0.1", "169.254.1.1", "224.0.0.1", "::1", "fe80::1", "ff02::1"} {
		a := netip.MustParseAddr(s)
		if !exclude.Contains(a) {
			t.Errorf("DefaultExclude() leaves out %v", a)
		}
	}
	for _, s := range []string{"64:ff9b::1", "64:ff9b:1::1"} {
		a := netip.MustParseAddr(s)
		if exclude.Contains(a) {
			t.Errorf("DefaultExclude() holds %v, a NAT64 address", a)
		}
	}
}

func TestValidateRejectsARouteOfAFamilyWithoutAnAddress(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Addresses = cfg.Addresses[:1]
	if err := Validate(cfg); err == nil {
		t.Errorf("Validate of IPv4 addresses with IPv6 routes = nil, want an error")
	}
}

// toNetconf carries every field of Config: a Config with each set marshals to the JSON of what it returns.
func TestEngineConfigCarriesEveryField(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Linux = LinuxConfig{Table: 100, RulePriority: 1000, StrictRoutes: true}
	cfg.Windows = WindowsConfig{RingCapacity: 0x20000, GUID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
	want, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(toNetconf(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("toNetconf marshals to\n%s\nwant the Config's\n%s", got, want)
	}
	for _, field := range []string{`"table"`, `"rulePriority"`, `"strictRoutes"`, `"ringCapacity"`, `"guid"`, `"routes"`} {
		if !strings.Contains(string(want), field) {
			t.Errorf("the Config marshals without %s: %s", field, want)
		}
	}
}

// ttFailingDevice is a TUN that Open did not make: its Read fails at once.
type ttFailingDevice struct{ closed chan struct{} }

func (d *ttFailingDevice) File() *os.File                          { return nil }
func (d *ttFailingDevice) Read([][]byte, []int, int) (int, error)  { return 0, errors.New("no packets") }
func (d *ttFailingDevice) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (d *ttFailingDevice) MTU() (int, error)                       { return 1500, nil }
func (d *ttFailingDevice) Name() (string, error)                   { return "tt0", nil }
func (d *ttFailingDevice) Events() <-chan wgtun.Event              { return nil }
func (d *ttFailingDevice) BatchSize() int                          { return 1 }
func (d *ttFailingDevice) Close() error                            { close(d.closed); return nil }

// Serve takes a TUN of wireguard-go that Open did not make, returns once reading it fails, and closes it.
func TestServeTakesAnyTUN(t *testing.T) {
	d := &ttFailingDevice{closed: make(chan struct{})}
	if err := Serve(t.Context(), d, nil, Options{}); err == nil {
		t.Error("Serve of a device whose Read fails = nil, want the error")
	}
	select {
	case <-d.closed:
	default:
		t.Error("Serve returned without closing the device")
	}
}

func TestFromEngineConfigInvertsEngineConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Linux = LinuxConfig{Table: 100, RulePriority: 1000, StrictRoutes: true}
	cfg.Windows = WindowsConfig{RingCapacity: 0x20000, GUID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
	want, _ := json.Marshal(cfg)
	got, _ := json.Marshal(fromNetconf(toNetconf(cfg)))
	if string(got) != string(want) {
		t.Errorf("fromNetconf(toNetconf(cfg)) marshals to\n%s\nwant\n%s", got, want)
	}
}

// Serve refuses rules it cannot serve, and the rules of a device that Open did not make without a Direct, which would have nowhere to let their flows through; it closes the device all the same.
func TestServeRefusesRulesItCannotServe(t *testing.T) {
	tcp, err := rule.Parse("tcp")
	if err != nil {
		t.Fatal(err)
	}
	direct := netflow.HandlerFunc(func(context.Context, netflow.Flow) {})
	for _, test := range []struct {
		name string
		opts Options
		want string
	}{
		{"no Direct", Options{Rules: []rule.Rule{tcp}}, "Direct"},
		{"never reached", Options{Rules: []rule.Rule{tcp, tcp}, Direct: direct}, "never reached"},
		{"unknown set", Options{Rules: []rule.Rule{{Network: rule.TCP, Sets: []string{"office"}}}, Direct: direct}, "office"},
	} {
		d := &ttFailingDevice{closed: make(chan struct{})}
		err := Serve(t.Context(), d, nil, test.opts)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: Serve = %v, want an error of %q", test.name, err, test.want)
		}
		select {
		case <-d.closed:
		default:
			t.Errorf("%s: Serve returned without closing the device", test.name)
		}
	}
}

// Options carries every field of the Options of the stack, which Serve hands it.
func TestOptionsCarryEveryFieldOfTheStack(t *testing.T) {
	ours := reflect.TypeFor[Options]()
	for f := range reflect.TypeFor[stack.Options]().Fields() {
		o, ok := ours.FieldByName(f.Name)
		if !ok || o.Type != f.Type {
			t.Errorf("Options has no field %s of %s", f.Name, f.Type)
		}
	}
}

func TestOptionsDecide(t *testing.T) {
	dst := rule.Traffic{Network: rule.UDP, Dst: netip.MustParseAddrPort("192.0.2.1:53")}
	if got := (Options{}).Decide(dst); got != rule.Capture {
		t.Errorf("Options without rules decide %v, want capture", got)
	}
	tcp, _ := rule.Parse("tcp")
	if got := (Options{Rules: []rule.Rule{tcp}}).Decide(dst); got != rule.Pass {
		t.Errorf("Options of tcp decide %v for UDP, want pass", got)
	}
}

func TestRuleRoutes(t *testing.T) {
	addresses := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}
	if got, want := RuleRoutes(addresses, nil, nil), DefaultRoutes(addresses); !got.Equal(want) {
		t.Errorf("RuleRoutes without rules = %v, want DefaultRoutes %v", got, want)
	}
	var rules []rule.Rule
	for _, text := range []string{"pass->@reserved", "reject:quic", "tcp->[2001:db8::/32]:443", "udp->@local:53", "tcp"} {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	got := RuleRoutes(addresses, rules, nil)
	for _, addr := range []string{"1.1.1.1", "8.8.8.8"} {
		if !got.Contains(netip.MustParseAddr(addr)) {
			t.Errorf("RuleRoutes = %v, want %s routed", got, addr)
		}
	}
	// The reserved blocks a rule lets through, the families without an address and the blocks no route reaches stay off the TUN.
	for _, addr := range []string{"10.0.0.1", "192.168.1.1", "127.0.0.1", "2001:db8::1"} {
		if got.Contains(netip.MustParseAddr(addr)) {
			t.Errorf("RuleRoutes = %v, want %s left off the TUN", got, addr)
		}
	}
}

// ttInboundDevice is a TUN that Open did not make, which reads the packets sent on inbound until it is closed and drops every packet written.
type ttInboundDevice struct {
	inbound chan []byte
	done    chan struct{}
	once    sync.Once
}

func (d *ttInboundDevice) File() *os.File                          { return nil }
func (d *ttInboundDevice) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (d *ttInboundDevice) MTU() (int, error)                       { return 1500, nil }
func (d *ttInboundDevice) Name() (string, error)                   { return "tt1", nil }
func (d *ttInboundDevice) Events() <-chan wgtun.Event              { return nil }
func (d *ttInboundDevice) BatchSize() int                          { return 1 }
func (d *ttInboundDevice) Close() error                            { d.once.Do(func() { close(d.done) }); return nil }

func (d *ttInboundDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-d.inbound:
		sizes[0] = copy(bufs[0][offset:], packet)
		return 1, nil
	case <-d.done:
		return 0, os.ErrClosed
	}
}

// ttUDPPacket is an IPv4 packet of a UDP datagram from source to target, without a UDP checksum.
func ttUDPPacket(source, target netip.AddrPort, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	from, to := source.Addr().As4(), target.Addr().As4()
	copy(packet[12:16], from[:])
	copy(packet[16:20], to[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(packet[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(packet[20:], source.Port())
	binary.BigEndian.PutUint16(packet[22:], target.Port())
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

// Serve decides each flow by the rules Options.Matcher returns at the time, so that they change while it serves.
func TestServeDecidesByTheRulesOfMatcherAtTheTimeOfEachFlow(t *testing.T) {
	rules := func(texts ...string) *rule.Matcher {
		t.Helper()
		var rs []rule.Rule
		for _, text := range texts {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatal(err)
			}
			rs = append(rs, r)
		}
		if err := rule.Check(rs, nil); err != nil {
			t.Fatal(err)
		}
		return rule.NewMatcher(rs, nil)
	}
	var current atomic.Pointer[rule.Matcher]
	current.Store(rules("pass->192.0.2.0/24", "udp"))
	captured, passed := make(chan netip.AddrPort, 4), make(chan netip.AddrPort, 4)
	record := func(to chan netip.AddrPort) netflow.Handler {
		return netflow.HandlerFunc(func(_ context.Context, f netflow.Flow) {
			to <- f.Client()
		})
	}
	d := &ttInboundDevice{inbound: make(chan []byte), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, d, record(captured), Options{Matcher: current.Load, Direct: record(passed)})
	}()
	target := netip.MustParseAddrPort("192.0.2.1:443")
	within := func(from, other chan netip.AddrPort, want netip.AddrPort, what string) {
		t.Helper()
		select {
		case got := <-from:
			if got != want {
				t.Fatalf("%s got the flow of %v, want that of %v", what, got, want)
			}
		case got := <-other:
			t.Fatalf("the flow of %v went the other way, want it to reach %s", got, what)
		case <-time.After(5 * time.Second):
			t.Fatalf("no flow reached %s", what)
		}
	}
	first := netip.MustParseAddrPort("198.18.0.2:50001")
	d.inbound <- ttUDPPacket(first, target, []byte("tt"))
	within(passed, captured, first, "Direct")

	current.Store(rules("udp"))
	second := netip.MustParseAddrPort("198.18.0.2:50002")
	d.inbound <- ttUDPPacket(second, target, []byte("tt"))
	within(captured, passed, second, "the handler")

	current.Store(nil)
	third := netip.MustParseAddrPort("198.18.0.2:50003")
	d.inbound <- ttUDPPacket(third, target, []byte("tt"))
	within(captured, passed, third, "the handler, without rules")

	cancel()
	<-served
}

// Serve refuses a Matcher with Rules or Sets, which it would not decide by, and closes the device all the same.
func TestServeRefusesMatcherWithRules(t *testing.T) {
	tcp, err := rule.Parse("tcp")
	if err != nil {
		t.Fatal(err)
	}
	direct := netflow.HandlerFunc(func(context.Context, netflow.Flow) {})
	matcher := func() *rule.Matcher { return nil }
	for _, test := range []struct {
		name string
		opts Options
		want string
	}{
		{"with Rules", Options{Matcher: matcher, Rules: []rule.Rule{tcp}, Direct: direct}, "Matcher"},
		{"with Sets", Options{Matcher: matcher, Sets: rule.Sets{"office": nil}, Direct: direct}, "Matcher"},
		{"without Direct", Options{Matcher: matcher}, "Direct"},
	} {
		d := &ttFailingDevice{closed: make(chan struct{})}
		err := Serve(t.Context(), d, nil, test.opts)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: Serve = %v, want an error of %q", test.name, err, test.want)
		}
		select {
		case <-d.closed:
		default:
			t.Errorf("%s: Serve returned without closing the device", test.name)
		}
	}
}
