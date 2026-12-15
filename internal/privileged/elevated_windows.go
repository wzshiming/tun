package privileged

import "golang.org/x/sys/windows"

// isElevated reports whether the token of the process is elevated.
func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
