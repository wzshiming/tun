package engine

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"

	"github.com/wzshiming/netflow/netset"

	"github.com/wzshiming/tun/internal/frame"
)

func ttDefaultConfig() Config {
	return Config{
		Addresses: ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64"),
		MTU:       1500,
		Routes:    ttRoutes(ttPrefixes("198.18.0.1/30", "fd00:6a77:7761::1/64")),
	}
}

// ttBypass is what the routes of ttRoutes leave to the existing routes.
var ttBypass = ttPrefixes("192.168.0.0/16", "10.0.0.0/8", "fe80::/64", "fd00::/8")

// ttRoutes returns the routes of the test configs of addresses: each of their families less ttBypass.
func ttRoutes(addresses []netip.Prefix) []netip.Prefix {
	return netset.Families(addresses).Difference(netset.PrefixesOf(ttBypass...)).Prefixes()
}

func ttPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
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
	cfg.Routes = ttPrefixes("0.0.0.0/1", "128.0.0.0/1", "2000::/3")
	var buf bytes.Buffer
	if err := frame.Write(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	if got, want := buf.String()[4:], `{"name":"tt0","addresses":["198.18.0.1/30","fd00:6a77:7761::1/64"],"mtu":1500,"routes":["0.0.0.0/1","128.0.0.0/1","2000::/3"]}`; got != want {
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
