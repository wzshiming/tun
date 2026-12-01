// Package idle ends what goes quiet: it calls a func once a duration passes without activity.
package idle

import "time"

// After calls onIdle once d passes without a touch; stop cancels it.
func After(d time.Duration, onIdle func()) (touch func(), stop func() bool) {
	timer := time.AfterFunc(d, onIdle)
	return func() { timer.Reset(d) }, timer.Stop
}
