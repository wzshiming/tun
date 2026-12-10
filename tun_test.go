package tun

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"

	"github.com/wzshiming/tun/internal/frame"
)

func ttDefaultConfig() Config {
	return Config{
		Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"),
		MTU:       1500,
		Bypass:    ttPrefixes("192.168.0.0/16", "10.0.0.0/8", "fe80::/64", "fd00::/8"),
	}
}

func ttPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

func TestHelperCommandIsTunHelper(t *testing.T) {
	if HelperCommand != "tun-helper" {
		t.Errorf("HelperCommand = %q, want tun-helper", HelperCommand)
	}
}

func TestNameDefaultsToTun(t *testing.T) {
	if got := (Config{}).name(); got != "tun" {
		t.Errorf("Config{}.name() = %q, want tun", got)
	}
	if got := (Config{Name: "wg"}).name(); got != "wg" {
		t.Errorf("Config{Name: wg}.name() = %q, want wg", got)
	}
}

func TestRequestCarriesTheConfig(t *testing.T) {
	cfg := ttDefaultConfig()
	cfg.Name = "tt0"
	var buf bytes.Buffer
	if err := frame.Write(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String()[4:], `{"name":"tt0","addresses":["198.18.0.1/30","fd00:6a77:7761::1/64"],"mtu":1500,"bypass":["192.168.0.0/16","10.0.0.0/8","fe80::/64","fd00::/8"]}`; got != want {
		t.Errorf("request frame %s, want %s", got, want)
	}
	var got Config
	if err := frame.Read(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Errorf("request round trip = %+v, want %+v", got, cfg)
	}
}
