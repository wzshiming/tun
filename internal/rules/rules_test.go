package rules

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/rule"
)

// served records which handler served a flow, and the name of its rule and its domain.
type served struct {
	mu     sync.Mutex
	by     string
	name   string
	domain string
}

func (s *served) handler(by string) netflow.Handler {
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.by, s.name, s.domain = by, rule.NameOf(ctx), netflow.Domain(ctx)
	})
}

func (s *served) get() (by, name, domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.by, s.name, s.domain
}

func parse(t *testing.T, texts ...string) []rule.Rule {
	t.Helper()
	var rules []rule.Rule
	for _, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatalf("Parse(%q): %v", text, err)
		}
		rules = append(rules, r)
	}
	return rules
}

func TestHandlerDecidesByTheFirstRule(t *testing.T) {
	var s served
	h, err := Handler(s.handler("capture"), Config{
		Rules: parse(t,
			"reject:udp->443",
			"pass->@reserved,@local",
			"office=tcp->@office",
			"dns=udp->53",
			"tcp",
		),
		Sets:    rule.Sets{"office": {netip.MustParsePrefix("1.2.3.0/24")}},
		Direct:  s.handler("direct"),
		IsLocal: func(addr netip.Addr) bool { return addr == netip.MustParseAddr("198.51.100.7") },
	})
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddrPort("198.18.0.1:50000")
	for _, test := range []struct {
		network, target string
		by, name        string
		rejected        bool
	}{
		{"udp", "192.0.2.1:443", "", "", true},
		{"tcp", "10.1.2.3:80", "direct", "", false},
		{"tcp", "198.51.100.7:80", "direct", "", false},
		{"tcp", "1.2.3.9:22", "capture", "office", false},
		{"udp", "8.8.8.8:53", "capture", "dns", false},
		{"tcp", "8.8.8.8:443", "capture", "", false},
		{"tcp", "[2001:4860::8888]:443", "capture", "", false},
		// No rule matches it.
		{"udp", "8.8.8.8:123", "direct", "", false},
		// ICMP is no traffic of a rule.
		{"icmp", "10.0.0.1:0", "capture", "", false},
	} {
		s = served{}
		f := flowtest.NewFlow(test.network, netip.MustParseAddrPort(test.target), client, nil)
		h.ServeFlow(context.Background(), f)
		by, name, _ := s.get()
		if by != test.by || name != test.name || f.Rejected() != test.rejected {
			t.Errorf("%s %s: served by %q, rule %q, rejected %v; want %q, %q, %v", test.network, test.target, by, name, f.Rejected(), test.by, test.name, test.rejected)
		}
	}
}

func TestHandlerOfNilRejectsTheCapturedFlows(t *testing.T) {
	var s served
	h, err := Handler(nil, Config{Rules: parse(t, "pass->@reserved", "tcp"), Direct: s.handler("direct")})
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParseAddrPort("198.18.0.1:50000")
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("8.8.8.8:443"), client, nil)
	h.ServeFlow(context.Background(), f)
	if !f.Rejected() {
		t.Error("a flow a capture rule matches was not rejected without a handler")
	}
	f = flowtest.NewFlow("tcp", netip.MustParseAddrPort("10.0.0.1:443"), client, nil)
	h.ServeFlow(context.Background(), f)
	if by, _, _ := s.get(); by != "direct" || f.Rejected() {
		t.Errorf("a flow a pass rule matches was served by %q, rejected %v; want direct", by, f.Rejected())
	}
}

func TestHandlerRefusesRulesCheckRefuses(t *testing.T) {
	for _, test := range []struct {
		name  string
		rules []string
		sets  rule.Sets
	}{
		{"never reached", []string{"tcp", "tcp->443"}, nil},
		{"unknown set", []string{"tcp->@office"}, nil},
		{"captures nothing", []string{"pass:tcp"}, nil},
	} {
		if _, err := Handler(nil, Config{Rules: parse(t, test.rules...), Sets: test.sets}); err == nil {
			t.Errorf("%s: Handler of %q succeeded", test.name, test.rules)
		}
	}
}

// TestHandlerSniffs checks that a flow whose rule depends on its protocol or its domain is decided by what its client sends first.
func TestHandlerSniffs(t *testing.T) {
	var s served
	h, err := Handler(s.handler("capture"), Config{
		Rules:        parse(t, "reject:tls->*.ads.example:443", "pass:ssh", "tcp"),
		Direct:       s.handler("direct"),
		SniffTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		first    []byte
		by       string
		rejected bool
	}{
		{"ssh", []byte("SSH-2.0-OpenSSH_9.0\r\n"), "direct", false},
		{"http", []byte("GET / HTTP/1.1\r\nHost: www.example\r\n\r\n"), "capture", false},
	} {
		s = served{}
		client, server := net.Pipe()
		go func() {
			client.Write(test.first)
		}()
		f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("198.18.0.1:50000"), server)
		h.ServeFlow(context.Background(), f)
		client.Close()
		by, _, _ := s.get()
		if by != test.by {
			t.Errorf("%s: served by %q, want %q", test.name, by, test.by)
		}
	}

	// A flow that tells nothing within the timeout is of the protocol unknown, which the rule of every TCP connection captures.
	s = served{}
	client, server := net.Pipe()
	defer client.Close()
	h, err = Handler(s.handler("capture"), Config{
		Rules:        parse(t, "pass:tls", "tcp"),
		Direct:       s.handler("direct"),
		SniffTimeout: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:25"), netip.MustParseAddrPort("198.18.0.1:50000"), server)
	h.ServeFlow(context.Background(), f)
	if by, _, _ := s.get(); by != "capture" {
		t.Errorf("a silent client was served by %q, want capture", by)
	}
}

// TestLocalAddrs checks that the addresses of the machine are listed once for every flow that comes within localAddrsTTL, and again after it.
func TestLocalAddrs(t *testing.T) {
	var lists atomic.Int32
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)},
	}
	var fail atomic.Bool
	now := time.Unix(1000, 0)
	l := &localAddrs{
		list: func() ([]net.Addr, error) {
			lists.Add(1)
			if fail.Load() {
				return nil, errors.New("no interfaces")
			}
			return addrs, nil
		},
		now: func() time.Time { return now },
	}
	for _, test := range []struct {
		addr string
		want bool
	}{
		{"192.168.1.5", true},
		{"::ffff:192.168.1.5", true},
		{"2001:db8::5", true},
		{"192.168.1.6", false},
	} {
		if got := l.contains(netip.MustParseAddr(test.addr)); got != test.want {
			t.Errorf("contains(%s) = %v, want %v", test.addr, got, test.want)
		}
	}
	if n := lists.Load(); n != 1 {
		t.Fatalf("the addresses were listed %d times within their TTL, want once", n)
	}
	now = now.Add(localAddrsTTL)
	fail.Store(true)
	if l.contains(netip.MustParseAddr("192.168.1.5")) {
		t.Error("an address was found after the addresses could not be listed")
	}
	if n := lists.Load(); n != 2 {
		t.Fatalf("the addresses were listed %d times after their TTL, want twice", n)
	}
}
