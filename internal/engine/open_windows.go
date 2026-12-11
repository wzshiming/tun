//go:build windows

package engine

import (
	"context"
	"os"
	"path/filepath"

	"github.com/wzshiming/tun/internal/hook"
)

// Open prompts for administrator privileges through UAC unless the process is elevated.
func Open(ctx context.Context, cfg Config) (*Device, error) {
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	if hook.IsElevated() {
		return openLocal(ctx, cfg)
	}

	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return nil, err
	}
	return openViaRelay(ctx, cfg, exe)
}
