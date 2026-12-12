package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/wzshiming/tun/internal/frame"
	"github.com/wzshiming/tun/internal/hook"
)

// Clean is CleanElevated in this process, which needs administrator privileges: it returns ErrNotElevated without them.
func Clean(ctx context.Context, cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if !hook.IsElevated() {
		return ErrNotElevated
	}
	return unconfigure(cfg, 0)
}

// CleanElevated removes what a TUN of cfg left behind when its process, and its helper, were killed before they could undo it:
// the policy rules of cfg that no TUN uses any more. The TUN itself and its routes went with the process.
// It leaves alone what a TUN still up uses, so it is safe to run beside one, and it prompts for administrator privileges unless the process is root.
func CleanElevated(ctx context.Context, cfg Config) error {
	if err := Validate(cfg); err != nil {
		return err
	}
	if hook.IsElevated() {
		return unconfigure(cfg, 0)
	}
	h, err := launchHelper(ctx, helperClean)
	if err != nil {
		return err
	}
	var rep reply
	h.conn.SetDeadline(time.Now().Add(relayConnectTimeout))
	if err = frame.Write(h.conn, cfg); err == nil {
		err = frame.Read(h.conn, &rep)
	}
	if err == nil && rep.Error != "" {
		err = errors.New(rep.Error)
	}
	if err != nil {
		h.abort()
		return fmt.Errorf("tun: tun helper: %w", err)
	}
	h.release()
	return nil
}
