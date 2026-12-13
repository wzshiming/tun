package elevated

import (
	"encoding/json"
	"testing"

	"github.com/wzshiming/tun"
)

// engineConfig carries every field of tun.Config, as tun's own copy does: a Config with each set marshals to the JSON of what it returns.
func TestEngineConfigCarriesEveryField(t *testing.T) {
	cfg := tun.DefaultConfig()
	cfg.Linux = tun.LinuxConfig{Table: 100, RulePriority: 1000, StrictRoutes: true}
	cfg.Windows = tun.WindowsConfig{RingCapacity: 0x20000, GUID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
	want, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(engineConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("engineConfig marshals to\n%s\nwant the Config's\n%s", got, want)
	}
}
