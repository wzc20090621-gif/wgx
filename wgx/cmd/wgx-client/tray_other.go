//go:build !windows

package main

import (
	"context"

	"wgx/internal/tray"
)

func runTrayLoop(ctx context.Context, opts tray.Options) error {
	return tray.Run(ctx, opts)
}
