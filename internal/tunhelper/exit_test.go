//go:build linux || windows

package tunhelper

import "github.com/wzshiming/elevate"

// ttExit is what elevate's Wait returns for a helper exiting with code.
func ttExit(code int) error {
	if code == 0 {
		return nil
	}
	return &elevate.ExitError{Code: code}
}
