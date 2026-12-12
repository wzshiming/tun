package engine

import (
	"net/netip"
	"strings"
	"testing"
)

func TestValidateName(t *testing.T) {
	ttCheckValidateName(t, []ttNameCase{
		{"a/b", true},
		{`a\b`, true},
		{"a\x00b", true},
		{"a\nb", true},
		{"a\x7fb", true},
	})
}

type ttNameCase struct {
	name    string
	wantErr bool
}

func ttCheckValidateName(t *testing.T, cases []ttNameCase) {
	t.Helper()
	for _, tc := range cases {
		err := validateName(tc.name)
		if (err != nil) != tc.wantErr {
			t.Errorf("validateName(%q) = %v, want error %t", tc.name, err, tc.wantErr)
		}
	}
}

func TestValidateRejectsAPathSeparatorInName(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Name = "../x"
	if err := Validate(cfg); err == nil {
		t.Errorf("validate accepted Name %q, want an error", cfg.Name)
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*Config)
		wantErr bool
		naming  string
	}{
		{"rejects no addresses", func(c *Config) { c.Addresses = nil }, true, ""},
		{"rejects three addresses", func(c *Config) {
			c.Addresses = ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64", "198.18.0.5/30")
		}, true, ""},
		{"rejects two IPv4 addresses", func(c *Config) { c.Addresses = ttPrefixes("198.18.0.1/30", "198.18.0.5/30") }, true, ""},
		{"rejects an address without host bits", func(c *Config) { c.Addresses = ttPrefixes("198.18.0.0/30") }, true, ""},
		{"rejects an IPv4-mapped IPv6 address", func(c *Config) { c.Addresses = ttPrefixes("::ffff:1.2.3.4/120") }, true, ""},
		{"rejects a loopback address", func(c *Config) { c.Addresses = ttPrefixes("127.0.0.1/8") }, true, "127.0.0.1"},
		{"rejects a multicast address", func(c *Config) { c.Addresses = ttPrefixes("224.0.0.1/4") }, true, "224.0.0.1"},
		{"rejects a link-local multicast address", func(c *Config) { c.Addresses = ttPrefixes("ff02::1/16") }, true, "ff02::1"},
		{"rejects the unspecified address", func(c *Config) { c.Addresses = ttPrefixes("0.0.0.0/0") }, true, "0.0.0.0"},
		{"rejects the unspecified address with a full-length prefix", func(c *Config) { c.Addresses = ttPrefixes("::/128") }, true, "::"},
		{"rejects a link-local address", func(c *Config) { c.Addresses = ttPrefixes("fe80::1/64") }, true, "fe80::1"},
		{"rejects a zero-length IPv4 prefix", func(c *Config) { c.Addresses = ttPrefixes("198.18.0.1/0") }, true, "198.18.0.1"},
		{"rejects a zero-length IPv6 prefix", func(c *Config) { c.Addresses = ttPrefixes("fd00::1/0") }, true, "fd00::1"},
		{"accepts a full-length IPv4 prefix", func(c *Config) { c.Addresses = ttPrefixes("198.18.0.1/32") }, false, ""},
		{"accepts a full-length IPv6 prefix", func(c *Config) { c.Addresses = ttPrefixes("fd00::1/128") }, false, ""},
		{"rejects an invalid include prefix", func(c *Config) { c.Include = []netip.Prefix{{}} }, true, "include"},
		{"accepts a table of its own", func(c *Config) { c.Table = 100 }, false, ""},
		{"accepts table 2147483647", func(c *Config) { c.Table = 1<<31 - 1 }, false, ""},
		{"rejects table main", func(c *Config) { c.Table = 254 }, true, "table"},
		{"rejects table compat", func(c *Config) { c.Table = 252 }, true, "table"},
		{"rejects a negative table", func(c *Config) { c.Table = -1 }, true, "table"},
		{"accepts rule priority 1", func(c *Config) { c.RulePriority = 1 }, false, ""},
		{"accepts rule priority 32764", func(c *Config) { c.RulePriority = 32764 }, false, ""},
		{"rejects rule priority 32765", func(c *Config) { c.RulePriority = 32765 }, true, "priority"},
		{"rejects a negative rule priority", func(c *Config) { c.RulePriority = -1 }, true, "priority"},
		{"accepts ring capacity 128 KiB", func(c *Config) { c.RingCapacity = 0x20000 }, false, ""},
		{"accepts ring capacity 64 MiB", func(c *Config) { c.RingCapacity = 0x4000000 }, false, ""},
		{"rejects ring capacity 64 KiB", func(c *Config) { c.RingCapacity = 0x10000 }, true, "ring capacity"},
		{"rejects ring capacity 128 MiB", func(c *Config) { c.RingCapacity = 0x8000000 }, true, "ring capacity"},
		{"rejects a ring capacity that is no power of two", func(c *Config) { c.RingCapacity = 0x300000 }, true, "ring capacity"},
		{"rejects a negative ring capacity", func(c *Config) { c.RingCapacity = -0x800000 }, true, "ring capacity"},
		{"accepts a GUID", func(c *Config) { c.GUID = "6ba7b810-9dad-11d1-80b4-00c04fd430c8" }, false, ""},
		{"accepts a GUID in braces", func(c *Config) { c.GUID = "{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}" }, false, ""},
		{"rejects a GUID without hyphens", func(c *Config) { c.GUID = "6ba7b8109dad11d180b400c04fd430c8" }, true, "GUID"},
		{"rejects the nil GUID", func(c *Config) { c.GUID = "00000000-0000-0000-0000-000000000000" }, true, "GUID"},
		{"rejects MTU 1279", func(c *Config) { c.MTU = 1279 }, true, ""},
		{"rejects MTU 65536", func(c *Config) { c.MTU = 65536 }, true, ""},
		{"accepts MTU 1280 with an unmasked bypass entry", func(c *Config) {
			c.MTU = 1280
			c.Bypass = append(c.Bypass, netip.MustParsePrefix("172.16.1.1/12"))
		}, false, ""},
		{"accepts MTU 65535 with an unmasked bypass entry", func(c *Config) {
			c.MTU = 65535
			c.Bypass = append(c.Bypass, netip.MustParsePrefix("172.16.1.1/12"))
		}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ttDefaultConfig()
			tc.edit(&cfg)
			err := Validate(cfg)
			if tc.wantErr && err == nil {
				t.Errorf("validate accepted %+v, want an error", cfg)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("Validate(%+v) = %v, want nil", cfg, err)
			}
			if tc.naming != "" && err != nil && !strings.Contains(err.Error(), tc.naming) {
				t.Errorf("Validate(%+v) = %v, want an error naming %s", cfg, err, tc.naming)
			}
		})
	}
}
