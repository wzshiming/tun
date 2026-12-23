package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"

	"github.com/wzshiming/netflow/defaultroute/netlink"
	"golang.org/x/sys/unix"
)

// handoverChildEnv marks the copy of the test binary that TestHandoverOfTheQueuesOfATUN runs in a new network namespace.
const handoverChildEnv = "TUN_TEST_HANDOVER_CHILD"

// TestHandoverOfTheQueuesOfATUN opens a TUN, hands its descriptors over as a process would to another, and checks that the device made of them is the TUN, holds it open and takes its changes, and that nothing is left once both are closed.
// The TUN lives in a copy of the test binary placed in a new network namespace.
func TestHandoverOfTheQueuesOfATUN(t *testing.T) {
	if os.Getenv(handoverChildEnv) == "1" {
		handoverChild(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHandoverOfTheQueuesOfATUN$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), handoverChildEnv+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	if err != nil && os.Geteuid() != 0 {
		t.Skipf("needs root for a network namespace and a TUN: %v", err)
	}
	t.Logf("child:\n%s", out)
	if err != nil {
		t.Fatalf("child in a new network namespace: %v", err)
	}
}

func handoverChild(t *testing.T) {
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("no TUN: %v", err)
	}
	cfg := Config{Addresses: ttHandoverPrefixes("198.18.0.1/30"), MTU: 1500, Routes: ttHandoverPrefixes("8.0.0.0/8")}
	opened, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer opened.Close()
	var files []*os.File
	for _, f := range opened.Files() {
		rc, err := f.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		// What another process receives over a socket is a duplicate too.
		rc.Control(func(fd uintptr) {
			dup, err := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, os.NewFile(uintptr(dup), "tun"))
		})
	}
	queues := len(files)
	dev, err := DeviceFromFiles(files)
	if err != nil {
		t.Fatalf("DeviceFromFiles: %v", err)
	}
	d := NewDevice(Handover{
		Device: dev, Interface: opened.Interface, Config: opened.Config(), Warnings: opened.Warnings,
		Reconfigure: func(ctx context.Context, cfg Config) (*Config, []string, error) {
			w, err := opened.Reconfigure(ctx, cfg)
			held := opened.Config()
			return &held, w, err
		},
		Release: opened.Close,
	})
	defer d.Close()
	if name, err := d.Name(); err != nil || name != opened.Interface {
		t.Errorf("the device handed over is %q, %v; want %s", name, err, opened.Interface)
	}
	if got := len(d.Files()); got != queues || queues == 0 {
		t.Errorf("the device handed over has %d queues, want the %d of the TUN", got, queues)
	}
	iface, err := net.InterfaceByName(opened.Interface)
	if err != nil {
		t.Fatal(err)
	}
	via := func(addr string) bool {
		r, err := netlink.RouteGet(netip.MustParseAddr(addr))
		return err == nil && r.Index == iface.Index
	}
	to := d.Config()
	to.Routes = ttHandoverPrefixes("9.0.0.0/8")
	if w, err := d.Reconfigure(t.Context(), to); err != nil || len(w) != 0 {
		t.Fatalf("Reconfigure = %q, %v", w, err)
	}
	if via("8.8.8.8") || !via("9.9.9.9") || !slices.Equal(d.Routes().Prefixes(), to.Routes) {
		t.Errorf("after Reconfigure: 8.8.8.8 via the TUN %v, 9.9.9.9 %v, Routes %v; want false, true, %v", via("8.8.8.8"), via("9.9.9.9"), d.Routes().Prefixes(), to.Routes)
	}
	if err := d.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if _, err := net.InterfaceByName(opened.Interface); err == nil {
		t.Errorf("%s still there after Close", opened.Interface)
	}
}
