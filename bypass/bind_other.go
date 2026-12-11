//go:build !darwin && !linux && !windows

package bypass

// bindDefault is nil where a socket cannot be bound to an interface.
var bindDefault bindFunc
