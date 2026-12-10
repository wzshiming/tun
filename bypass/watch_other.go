//go:build !darwin && !linux && !windows

package bypass

// openRouteEvents is nil where route changes cannot be watched; the caches then fall back to a short TTL.
var openRouteEvents func() (routeEvents, error)
