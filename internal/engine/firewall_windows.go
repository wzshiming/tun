package engine

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// runNetsh runs netsh with args; tests swap it.
var runNetsh = func(args ...string) error {
	out, err := exec.Command("netsh", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// allowPeers puts the firewall rule of peerRuleArgs for the TUN name and addresses in place of any rule of its name, which a run killed before closing its TUN may have left.
func allowPeers(name string, addresses []netip.Prefix) error {
	removePeers(name)
	args := peerRuleArgs(name, addresses)
	if args == nil {
		return nil
	}
	return runNetsh(args...)
}

// removePeers deletes the firewall rule of the TUN name; that there is none is no error.
func removePeers(name string) {
	runNetsh("advfirewall", "firewall", "delete", "rule", "name="+peerRuleName(name))
}
