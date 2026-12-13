// The tests of flags.go, the same in tun and tproxy as that file is.

package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/relay"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPrefixListDefaultsUntilAFlagSetsIt(t *testing.T) {
	defaults := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::/8")}
	for _, tc := range []struct {
		name   string
		values []string
		want   string
	}{
		{"unset keeps the defaults", nil, "127.0.0.0/8,::/8"},
		{"a value replaces them", []string{"10.0.0.0/8"}, "10.0.0.0/8"},
		{"default adds them to others", []string{"default", "10.0.0.0/8"}, "127.0.0.0/8,::/8,10.0.0.0/8"},
		{"a comma-separated list", []string{"10.0.0.0/8, fd00::/8,default"}, "10.0.0.0/8,fd00::/8,127.0.0.0/8,::/8"},
		{"an address is a prefix of its own", []string{"10.0.0.1,fd00::1"}, "10.0.0.1/32,fd00::1/128"},
		{"an empty value alone leaves none", []string{""}, ""},
		{"an empty value adds nothing", []string{"", "10.0.0.0/8"}, "10.0.0.0/8"},
	} {
		p := newPrefixList(defaults)
		for _, v := range tc.values {
			if err := p.Set(v); err != nil {
				t.Fatalf("%s: Set(%q) = %v", tc.name, v, err)
			}
		}
		if got := p.String(); got != tc.want {
			t.Errorf("%s: after Set %q the list is %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	for _, v := range []string{"10.0.0.0/33", "example.com"} {
		if err := newPrefixList(nil).Set(v); err == nil {
			t.Errorf("Set(%q) = nil, want an error", v)
		}
	}
	var unset *list[netip.Prefix]
	if unset.String() != "" {
		t.Error("String of a nil list is not empty")
	}
}

func TestRelayFlags(t *testing.T) {
	parse := func(icmp bool, args ...string) (relay.Config, error) {
		c := relay.Config{ICMP: icmp}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		relayFlags(fs, &c)
		return c, fs.Parse(args)
	}
	c, err := parse(false)
	if err != nil || c.ReadyPort != 80 || !c.ResetOnChange || c.DNS != nil {
		t.Fatalf("defaults = %+v, %v; want ReadyPort 80, ResetOnChange and no DNS", c, err)
	}
	c, err = parse(true, "-dns=192.0.2.53:53", "-dns=[2001:db8::53]:5353", "-ready-port=0", "-reset-on-change=false", "-udp-idle=5s", "-icmp-idle=2s")
	if err != nil || !slices.Equal(c.DNS, []string{"192.0.2.53:53", "[2001:db8::53]:5353"}) || c.ReadyPort != 0 || c.ResetOnChange || c.UDPIdle != 5*time.Second || c.ICMPIdle != 2*time.Second {
		t.Fatalf("parsed %+v, %v", c, err)
	}
	if len(c.DNSMiddleware) != 0 {
		t.Fatalf("parsed %+v, want no DNS filter by default", c)
	}
	c, err = parse(false, "-dns-filter-ipv4", "-dns-filter-ipv6")
	if err != nil || len(c.DNSMiddleware) != 2 {
		t.Fatalf("parsed %+v, %v; want both DNS filters", c, err)
	}
	c, err = parse(false, "-dns-filter-ipv6", "-dns-filter-ipv6", "-dns-filter-ipv4", "-dns-filter-ipv4=false")
	if err != nil || len(c.DNSMiddleware) != 1 {
		t.Fatalf("parsed %+v, %v; want the IPv6 filter alone", c, err)
	}
	if c.Sniff || c.SniffTimeout != 0 {
		t.Fatalf("parsed %+v, want no sniffing by default", c)
	}
	c, err = parse(false, "-sniff", "-sniff-timeout=1s")
	if err != nil || !c.Sniff || c.SniffTimeout != time.Second {
		t.Fatalf("parsed %+v, %v; want sniffing for 1s", c, err)
	}
	for _, value := range []string{"1.1.1.1", "1.1.1.1:", ":53", "1.1.1.1:domain", "1.1.1.1:70000"} {
		if _, err := parse(false, "-dns="+value); err == nil {
			t.Errorf("-dns=%s accepted", value)
		}
	}
	for _, value := range []string{"-1", "65536", "x"} {
		if _, err := parse(false, "-ready-port="+value); err == nil {
			t.Errorf("-ready-port=%s accepted", value)
		}
	}
	if _, err := parse(false, "-icmp-idle=1s"); err == nil {
		t.Error("-icmp-idle defined without ICMP")
	}
}

// TestDNSFilterFlagFiltersDNS sends a TCP AAAA query through the handler of the flags: with -dns-filter-ipv6 the filter answers it without an address and asks no server, without it the upstream is dialled.
func TestDNSFilterFlagFiltersDNS(t *testing.T) {
	for _, filter := range []bool{false, true} {
		var dialed atomic.Bool
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			dialed.Store(true)
			return nil, errors.New("no upstream in the test")
		}
		c := relay.Config{Logger: log.New(io.Discard, "", 0)}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		relayFlags(fs, &c)
		if err := fs.Parse([]string{fmt.Sprintf("-dns-filter-ipv6=%t", filter)}); err != nil {
			t.Fatal(err)
		}
		h := c.Handler(dial, nil)

		client, server := net.Pipe()
		f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("198.18.0.2:40000"), server)
		done := make(chan struct{})
		go func() { defer close(done); h.ServeFlow(t.Context(), f) }()

		b := dnsmessage.NewBuilder(make([]byte, 2, 512), dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET})
		query, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		binary.BigEndian.PutUint16(query, uint16(len(query)-2))
		client.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := client.Write(query); err != nil {
			t.Fatalf("filter %t: write query: %v", filter, err)
		}
		var n [2]byte
		if _, err := io.ReadFull(client, n[:]); err != nil {
			t.Fatalf("filter %t: read reply: %v", filter, err)
		}
		reply := make([]byte, binary.BigEndian.Uint16(n[:]))
		if _, err := io.ReadFull(client, reply); err != nil {
			t.Fatalf("filter %t: read reply: %v", filter, err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil {
			t.Fatalf("filter %t: unpack reply: %v", filter, err)
		}
		client.Close()
		<-done

		if filter {
			if dialed.Load() || m.Header.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
				t.Errorf("with -dns-filter-ipv6: dialed %t, reply %v with %d answers; want no dial and an empty success", dialed.Load(), m.Header.RCode, len(m.Answers))
			}
		} else if !dialed.Load() {
			t.Errorf("without a filter: reply %v without dialing the upstream, want it asked", m.Header.RCode)
		}
	}
}

// TestSniffFlagCarriesTheDomainToTheDial sends a TLS ClientHello for example.com to 192.0.2.1:443 through the handler of the flags:
// with -sniff the dial for the flow has the domain, without it none.
func TestSniffFlagCarriesTheDomainToTheDial(t *testing.T) {
	for _, sniffing := range []bool{false, true} {
		domains := make(chan string, 1)
		dial := func(ctx context.Context, network, address string) (net.Conn, error) {
			domains <- netflow.Domain(ctx)
			return nil, errors.New("no target in the test")
		}
		c := relay.Config{Logger: log.New(io.Discard, "", 0)}
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		relayFlags(fs, &c)
		if err := fs.Parse([]string{fmt.Sprintf("-sniff=%t", sniffing)}); err != nil {
			t.Fatal(err)
		}
		h := c.Handler(dial, nil)

		client, server := net.Pipe()
		f := flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("198.18.0.2:40000"), server)
		go h.ServeFlow(t.Context(), f)
		go tls.Client(client, &tls.Config{ServerName: "example.com"}).HandshakeContext(t.Context())

		select {
		case domain := <-domains:
			want := ""
			if sniffing {
				want = "example.com"
			}
			if domain != want {
				t.Errorf("-sniff=%t: the dial has domain %q, want %q", sniffing, domain, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("-sniff=%t: no dial 10s after the ClientHello", sniffing)
		}
		client.Close()
	}
}
