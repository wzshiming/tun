package tun

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func ttHandoverPrefixes(s ...string) []netip.Prefix {
	prefixes := make([]netip.Prefix, len(s))
	for i, p := range s {
		prefixes[i] = netip.MustParsePrefix(p)
	}
	return prefixes
}

// ttHandoverConfig is the Config of a TUN of the test, in the form a Device reports it.
func ttHandoverConfig(routes ...string) Config {
	return Config{Name: "tt0", Addresses: ttHandoverPrefixes("10.0.0.1/24"), MTU: 1500, Routes: ttHandoverPrefixes(routes...), Linux: LinuxConfig{Table: 7}}
}

func TestNewDeviceReportsAndChangesTheTUNOfAnotherProcess(t *testing.T) {
	dev := &ttFailingDevice{closed: make(chan struct{})}
	var asked []Config
	var answer func(Config) (*Config, []string, error)
	released := 0
	d := NewDevice(Handover{
		Device:    dev,
		Interface: "tt0",
		Warnings:  []string{"w"},
		Config:    ttHandoverConfig("1.0.0.0/8"),
		Reconfigure: func(_ context.Context, cfg Config) (*Config, []string, error) {
			asked = append(asked, cfg)
			return answer(cfg)
		},
		Release: func() error {
			select {
			case <-dev.closed:
			default:
				t.Error("released before the TUN was closed")
			}
			released++
			return errors.New("tt: release")
		},
	})
	if got, want := d.Config(), ttHandoverConfig("1.0.0.0/8"); !reflect.DeepEqual(got, want) || d.Interface != "tt0" || !slices.Equal(d.Warnings, []string{"w"}) {
		t.Fatalf("the device is %s of %+v, warnings %q; want tt0 of %+v, w", d.Interface, got, d.Warnings, want)
	}
	if got, want := d.Routes().Prefixes(), ttHandoverPrefixes("1.0.0.0/8"); !slices.Equal(got, want) {
		t.Errorf("Routes = %v, want %v", got, want)
	}
	if files := d.Files(); len(files) > 1 {
		t.Errorf("Files = %v of a device of no queue, want its File at most", files)
	}

	to := ttHandoverConfig("9.0.0.0/8")
	to.MTU = 1400
	answer = func(cfg Config) (*Config, []string, error) { return &cfg, []string{"w2"}, nil }
	if w, err := d.Reconfigure(t.Context(), to); err != nil || !slices.Equal(w, []string{"w2"}) {
		t.Fatalf("Reconfigure = %q, %v, want the warning of the other process", w, err)
	}
	if len(asked) != 1 || !reflect.DeepEqual(asked[0], to) || !reflect.DeepEqual(d.Config(), to) {
		t.Errorf("asked for %+v and holds %+v, want %+v for both", asked, d.Config(), to)
	}
	if mtu, _ := d.MTU(); mtu != 1400 {
		t.Errorf("MTU = %d, want 1400", mtu)
	}

	// A failure leaves what the other process says the TUN holds, and what it held before when it says nothing.
	boom := errors.New("tt: boom")
	part := ttHandoverConfig("9.0.0.0/8", "7.0.0.0/8")
	answer = func(Config) (*Config, []string, error) { return &part, nil, boom }
	if _, err := d.Reconfigure(t.Context(), ttHandoverConfig("7.0.0.0/8")); err != boom || !reflect.DeepEqual(d.Config(), part) {
		t.Errorf("Reconfigure = %v, the device holds %+v; want the failure and %+v", err, d.Config(), part)
	}
	answer = func(Config) (*Config, []string, error) { return nil, nil, boom }
	if _, err := d.Reconfigure(t.Context(), ttHandoverConfig("6.0.0.0/8")); err != boom || !reflect.DeepEqual(d.Config(), part) {
		t.Errorf("Reconfigure = %v, the device holds %+v; want the failure and %+v as before", err, d.Config(), part)
	}

	if err := d.Close(); err == nil || err.Error() != "tt: release" || released != 1 {
		t.Errorf("Close = %v after %d releases, want the error of one", err, released)
	}
}

func TestADeviceHandedOverWithoutReconfigureKeepsItsConfig(t *testing.T) {
	cfg := ttHandoverConfig("1.0.0.0/8")
	d := NewDevice(Handover{Device: &ttFailingDevice{closed: make(chan struct{})}, Config: cfg})
	defer d.Close()
	if _, err := d.Reconfigure(t.Context(), ttHandoverConfig("9.0.0.0/8")); err == nil || !reflect.DeepEqual(d.Config(), cfg) {
		t.Errorf("Reconfigure = %v, the device holds %+v; want an error and %+v", err, d.Config(), cfg)
	}
}

func TestDeviceFromFilesNeedsADescriptor(t *testing.T) {
	if dev, err := DeviceFromFiles(nil); err == nil {
		dev.Close()
		t.Error("DeviceFromFiles(nil) = nil, want an error")
	}
}
