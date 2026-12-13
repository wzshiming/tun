//go:build darwin || linux || windows

package bypass

import (
	"testing"

	"github.com/wzshiming/netflow/netset"
)

func TestNewDialerResolvesNamesThroughItself(t *testing.T) {
	d := NewDialer(ttFixed(netset.Prefixes{}))
	if d == nil || d.Resolver == nil {
		t.Fatal("NewDialer of an empty set: Resolver = nil, want a pure-Go resolver dialing through the bypass dialer")
	}
	if !d.Resolver.PreferGo {
		t.Error("Resolver.PreferGo = false, want true so lookups go through Resolver.Dial")
	}
	if d.Resolver.Dial == nil {
		t.Error("Resolver.Dial = nil, want the dialer's own DialContext")
	}
}
