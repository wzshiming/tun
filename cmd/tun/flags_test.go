// The tests of flags.go, the same in tun and tproxy as that file is.

package main

import (
	"flag"
	"io"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/netflow/relay"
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
	if c.DNSFilterA || c.DNSFilterAAAA {
		t.Fatalf("parsed %+v, want no DNS filter by default", c)
	}
	c, err = parse(false, "-dns-filter-ipv4", "-dns-filter-ipv6")
	if err != nil || !c.DNSFilterA || !c.DNSFilterAAAA {
		t.Fatalf("parsed %+v, %v; want both DNS filters", c, err)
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
