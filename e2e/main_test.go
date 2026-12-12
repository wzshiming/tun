package e2e

import (
	"os"
	"testing"

	"github.com/wzshiming/tun/elevated"
)

// TestMain runs the helper when Open launches this binary as one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == elevated.HelperCommand {
		os.Exit(elevated.Helper(os.Args[2:]))
	}
	os.Exit(m.Run())
}
