//go:build darwin || linux

package tunhelper

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUIDIsOurOwnOverALoopedSocket(t *testing.T) {
	// t.TempDir can be too long a path for a socket on darwin.
	dir, err := os.MkdirTemp("", "peercred-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Skipf("listen: %v", err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if uid, err := peerUID(conn); err != nil || uid != uint32(os.Geteuid()) {
		t.Errorf("UID = %d, %v; want %d", uid, err, os.Geteuid())
	}
}
