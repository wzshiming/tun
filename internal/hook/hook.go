// Package hook holds the process-level seams that tests replace.
package hook

// IsElevated reports whether the process already has administrator privileges.
var IsElevated func() bool = isElevated
