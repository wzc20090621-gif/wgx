//go:build !windows

package tray

import (
	"context"
	"errors"
)

// Options configures how the tray companion locates and talks to the local client console.
type Options struct {
	DataDir string
	WebURL  string
	Token   string
}

// Run starts the system tray UI on Windows.
func Run(_ context.Context, _ Options) error {
	return errors.New("system tray icon is only supported on Windows")
}
