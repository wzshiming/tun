// Package rules serves the flows of a TUN as the rules of package rule of netflow say: those a capture rule matches by the handler, those a reject rule matches rejected, and the others, which a pass rule or no rule matches, relayed to their target off the TUN.
package rules

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/rule"
	"github.com/wzshiming/netflow/sniff"
)

// Config is what Handler serves the flows by.
type Config struct {
	// Rules decide what becomes of the TCP and UDP flows, the first that matches with its Action; the sets they name are those of Sets.
	Rules []rule.Rule
	Sets  rule.Sets
	// SniffTimeout is how long a flow whose rule depends on its protocol or its domain waits for its client to send what tells them; 0 means 300ms.
	SniffTimeout time.Duration
	// Direct serves the flows the rules let through: it relays them to their target off the TUN.
	Direct netflow.Handler
	// IsLocal reports whether an address is one of the machine, which a rule of @local matches; nil takes the addresses of the interfaces of the machine.
	IsLocal func(netip.Addr) bool
}

// Handler returns h with each TCP and UDP flow served as the first rule of cfg that matches it says, see rule.Matcher.Find: the flow of a capture rule is served by h with a ctx that carries the name of the rule, see rule.WithName, that of a reject rule is rejected,
// and that of a pass rule or of no rule is served by cfg.Direct. A nil h rejects the flows of the capture rules. The flows of another network, ICMP, are served by h as they are.
// A flow whose rule depends on its protocol or its domain is accepted and sniffed first, within cfg.SniffTimeout, by the sniff.Handler of netflow, and its ctx carries the domain found, see netflow.Domain.
// It fails on rules rule.Check refuses.
func Handler(h netflow.Handler, cfg Config) (netflow.Handler, error) {
	if err := rule.Check(cfg.Rules, cfg.Sets); err != nil {
		return nil, err
	}
	isLocal := cfg.IsLocal
	if isLocal == nil {
		isLocal = machineAddrs.contains
	}
	m := rule.NewMatcher(cfg.Rules, cfg.Sets)
	serve := func(ctx context.Context, flow netflow.Flow, r rule.Rule, ok bool) {
		switch {
		case !ok || r.Action == rule.Pass:
			cfg.Direct.ServeFlow(ctx, flow)
		case r.Action == rule.Reject || h == nil:
			flow.Reject()
		default:
			if r.Name != "" {
				ctx = rule.WithName(ctx, r.Name)
			}
			h.ServeFlow(ctx, flow)
		}
	}
	sniffer := &sniff.Handler{Timeout: cfg.SniffTimeout, Handler: netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
		t := ctx.Value(trafficKey{}).(rule.Traffic)
		t.Protocol, t.Domain = sniff.ProtocolOf(ctx), netflow.Domain(ctx)
		if t.Protocol == rule.AnyProtocol {
			// A flow that could not be read tells nothing either.
			t.Protocol = rule.Unknown
		}
		r, ok, _ := m.Find(t)
		serve(ctx, flow, r, ok)
	})}
	return netflow.HandlerFunc(func(ctx context.Context, flow netflow.Flow) {
		network := rule.Network(flow.Network())
		if network != rule.TCP && network != rule.UDP {
			if h == nil {
				flow.Reject()
				return
			}
			h.ServeFlow(ctx, flow)
			return
		}
		t := rule.Traffic{Network: network, Dst: flow.Target(), Src: flow.Client()}
		if m.Local() {
			t.Local = isLocal(t.Dst.Addr())
		}
		r, ok, needs := m.Find(t)
		if needs {
			sniffer.ServeFlow(context.WithValue(ctx, trafficKey{}, t), flow)
			return
		}
		serve(ctx, flow, r, ok)
	}), nil
}

// trafficKey is the key of the traffic of a flow in its ctx, which Handler hands to the sniff.Handler and gets back with the flow sniffed.
type trafficKey struct{}

// machineAddrs are the addresses of the machine, which a rule of @local matches.
var machineAddrs = &localAddrs{list: net.InterfaceAddrs}

// localAddrsTTL is how long the addresses of the machine are taken for what they were when they were listed. Listing them asks the kernel about every interface, which takes longer than the rest of matching a flow many times over: they are listed at most once in that time, however many flows come.
const localAddrsTTL = time.Second

// localAddrs are the addresses of the machine, listed again once they are older than localAddrsTTL.
type localAddrs struct {
	// list lists the addresses, net.InterfaceAddrs; now is the clock, time.Now when nil. A test puts fakes in their place.
	list func() ([]net.Addr, error)
	now  func() time.Time

	// listed are the addresses as they were last listed, nil before the first time.
	listed atomic.Pointer[addrSnapshot]
	// listing is held by the goroutine that lists the addresses, the others go by those listed before meanwhile, if there are any.
	listing sync.Mutex
}

// addrSnapshot are the addresses of the machine, unmapped, as they were listed at a time.
type addrSnapshot struct {
	addrs map[netip.Addr]struct{}
	at    time.Time
}

// contains reports whether addr is an address of the machine.
func (l *localAddrs) contains(addr netip.Addr) bool {
	_, ok := l.snapshot().addrs[addr.Unmap()]
	return ok
}

// snapshot returns the addresses of the machine, listing them again when they are too old. A goroutine that finds another listing them goes by the old ones, unless there are none yet.
func (l *localAddrs) snapshot() *addrSnapshot {
	now := l.clock()
	s := l.listed.Load()
	if s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	if s != nil {
		if !l.listing.TryLock() {
			return s
		}
	} else {
		l.listing.Lock()
	}
	defer l.listing.Unlock()
	// Another goroutine may have listed them while this one waited.
	if s := l.listed.Load(); s != nil && now.Sub(s.at) < localAddrsTTL {
		return s
	}
	s = &addrSnapshot{addrs: map[netip.Addr]struct{}{}, at: now}
	// A machine whose addresses cannot be listed has none a rule could match; it is asked again after localAddrsTTL.
	addrs, _ := l.list()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			s.addrs[p.Addr().Unmap()] = struct{}{}
		}
	}
	l.listed.Store(s)
	return s
}

func (l *localAddrs) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}
