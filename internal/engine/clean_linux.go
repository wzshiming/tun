package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/netconf"
	"github.com/wzshiming/tun/internal/privileged"
)

// Clean is CleanElevated in this process, which needs administrator privileges: it returns ErrNotElevated without them.
func Clean(ctx context.Context, cfg netconf.Config) error {
	if err := netconf.Validate(cfg); err != nil {
		return err
	}
	if !privileged.IsElevated() {
		return ErrNotElevated
	}
	return unconfigure(cfg, 0)
}

// CleanElevated removes what a TUN of cfg left behind when its process, and its helper, were killed before they could undo it:
// the policy rules of cfg that no TUN uses any more. The TUN itself and its routes went with the process.
// It leaves alone what a TUN still up uses, so it is safe to run beside one, and it prompts for administrator privileges unless the process is root.
func CleanElevated(ctx context.Context, cfg netconf.Config, start privileged.Start) error {
	if err := netconf.Validate(cfg); err != nil {
		return err
	}
	if privileged.IsElevated() {
		return unconfigure(cfg, 0)
	}
	h, err := start(ctx, []string{helperClean})
	if err != nil {
		return err
	}
	conn, err := helperConn(h)
	var rep reply
	if err == nil {
		conn.SetDeadline(time.Now().Add(relayConnectTimeout))
		err = frame.Write(conn, cfg)
	}
	if err == nil {
		err = frame.Read(conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err != nil {
		h.Kill()
		return fmt.Errorf("tun: tun helper: %w", err)
	}
	releaseHelper(h)
	return nil
}
