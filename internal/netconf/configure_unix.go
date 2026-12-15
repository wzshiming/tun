//go:build darwin || linux

package netconf

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// step is one configuration command, on linux a netlink request written as an ip(8) command; v6 marks the IPv6 ones, which IPv4 can do without.
type step struct {
	argv []string
	v6   bool
	// after, when set, runs once the command succeeded; its warning does not fail the configuration.
	after func(ctx context.Context, t tools, run runFunc) (warning string)
}

// tools are the paths of the configuration commands; linux needs none.
type tools struct {
	ifconfig, route string
}

// runFunc carries out a step's argv.
type runFunc func(ctx context.Context, argv []string) error

var runCommand runFunc = defaultRun

var runOutput = func(ctx context.Context, argv []string) ([]byte, error) {
	return exec.CommandContext(ctx, argv[0], argv[1:]...).Output()
}

// addresses returns cfg's IPv4 and IPv6 address, each invalid when absent.
func addresses(cfg Config) (a4, a6 netip.Prefix) {
	for _, p := range cfg.Addresses {
		if p.Addr().Is4() {
			a4 = p
		} else {
			a6 = p
		}
	}
	return a4, a6
}

func configure(ctx context.Context, t tools, name string, cfg Config, run runFunc) (warnings []string, err error) {
	ss, err := steps(t, name, cfg)
	if err != nil {
		return nil, err
	}
	skipV6 := false
	for _, s := range ss {
		if s.v6 && skipV6 {
			continue
		}
		if err = run(ctx, s.argv); err == nil {
			if s.after != nil {
				if warning := s.after(ctx, t, run); warning != "" {
					warnings = append(warnings, warning)
				}
			}
			continue
		}
		cmd := strings.Join(s.argv, " ")
		if !failureWarns(cfg, s.v6) {
			return nil, fmt.Errorf("%s: %w", cmd, err)
		}
		warnings = append(warnings, fmt.Sprintf("ipv6: %s: %v", cmd, err))
		skipV6 = true
	}
	return warnings, nil
}

// Configure configures the TUN name, which is up already, as cfg describes, and returns the warnings of the IPv6 steps that failed beside IPv4.
func Configure(ctx context.Context, name string, cfg Config) (warnings []string, err error) {
	return configure(ctx, defaultTools(), name, cfg, runCommand)
}

// Follow keeps what the configuration of the TUN name relies on of the system's routes in place as the network changes, until stop is called;
// hasV4 reports whether the TUN holds an IPv4 address then.
func Follow(name string, hasV4 func() bool) (stop func()) {
	return follow(defaultTools(), name, hasV4, runCommand)
}

// LocalOps returns the steps that change the configuration of the TUN name, of interface index, opened as base.
func LocalOps(name string, index int, base Config) Ops {
	return liveOpsOf(defaultTools(), name, index, base, runCommand)
}

// Unconfigure undoes what the TUN of cfg, of interface index, would leave behind once it is gone, which leaves alone what another TUN uses;
// index 0 names no interface, for what a TUN that is gone left.
func Unconfigure(cfg Config, index int) error {
	return unconfigure(cfg, index)
}
