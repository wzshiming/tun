//go:build !unix && !windows

package hook

// isElevated reports false: the platform has no administrator privileges this package knows of.
func isElevated() bool { return false }
