// Package privileged tells whether the process has the administrator privileges the TUN needs, which nothing here asks for.
package privileged

// IsElevated reports whether the process already has administrator privileges; tests replace it.
var IsElevated func() bool = isElevated
