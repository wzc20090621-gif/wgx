package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"wgx/internal/tray"
)

func defaultClientDataDir() string {
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
		return filepath.Join(pd, "wgx-client")
	}
	return filepath.Join(".", "wgx-client-data")
}

func main() {
	fs := flag.NewFlagSet("wgx-tray", flag.ContinueOnError)
	dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
	webURL := fs.String("web-url", "", "optional base URL of running wgx-client service")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := tray.Run(ctx, tray.Options{
		DataDir: absData,
		WebURL:  strings.TrimSpace(*webURL),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
