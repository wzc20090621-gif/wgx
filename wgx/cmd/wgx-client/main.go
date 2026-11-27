package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"wgx/internal/client"
	"wgx/internal/tray"
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	if len(args) == 0 {
		if isWindowsService() {
			return runWindowsService(defaultClientDataDir())
		}
		printUsage()
		return nil
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "tray":
		return cmdTray(args[1:])
	case "service":
		return cmdService(args[1:])
	case "import":
		return cmdImport(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func defaultClientDataDir() string {
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
		return filepath.Join(pd, "wgx-client")
	}
	return filepath.Join(".", "wgx-client-data")
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
	noTunnel := fs.Bool("no-tunnel", false, "run with in-memory tunnel mock (safe testing without drivers)")
	webListen := fs.String("web-listen", "", "override local Web UI listen address (e.g. 127.0.0.1:19091)")
	withTray := fs.Bool("tray", false, "show Windows system tray icon while running")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}

	rt, err := client.NewRuntime(client.ControllerOptions{
		DataDir:           absData,
		NoTunnel:          *noTunnel,
		WebListenOverride: *webListen,
	})
	if err != nil {
		return err
	}

	if err := rt.Start(context.Background()); err != nil {
		return err
	}

	st := rt.Controller().Store().Snapshot()
	fmt.Println("=======================================================")
	fmt.Println(" wgx-client running")
	fmt.Printf(" Data Dir     : %s\n", absData)
	fmt.Printf(" Web UI       : %s\n", rt.WebURL())
	fmt.Printf(" Direct Login : %s/?token=%s\n", rt.WebURL(), rt.UIToken())
	fmt.Printf(" UI Token     : %s\n", rt.UIToken())
	fmt.Printf(" Route Mode   : %s (Safe Connect=%v)\n", st.RouteMode, st.SafeConnect)
	if *noTunnel {
		fmt.Println(" Tunnel Mode  : --no-tunnel (in-memory mock)")
	} else {
		fmt.Printf(" Tunnel NIC   : %s\n", st.InterfaceName)
	}
	fmt.Println("=======================================================")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	if *withTray {
		trayErr := runTrayLoop(ctx, tray.Options{
			WebURL: rt.WebURL(),
			Token:  rt.UIToken(),
		})
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = rt.Stop(stopCtx)
		stopCancel()
		return trayErr
	}

	<-ctx.Done()
	fmt.Println("\nShutting down wgx-client...")
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	return rt.Stop(stopCtx)
}

func cmdTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
	webURL := fs.String("web-url", "", "optional base URL of running wgx-client service")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runTrayLoop(ctx, tray.Options{
		DataDir: absData,
		WebURL:  strings.TrimSpace(*webURL),
	})
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("service subcommand requires one of: run, install, uninstall")
	}
	switch args[0] {
	case "run":
		fs := flag.NewFlagSet("service run", flag.ContinueOnError)
		dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		absData, err := filepath.Abs(*dataDir)
		if err != nil {
			return err
		}
		return runWindowsService(absData)
	case "install":
		fs := flag.NewFlagSet("service install", flag.ContinueOnError)
		dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		absData, err := filepath.Abs(*dataDir)
		if err != nil {
			return err
		}
		return installWindowsService(absData)
	case "uninstall":
		return uninstallWindowsService()
	default:
		return fmt.Errorf("unknown service action %q", args[0])
	}
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
	uri := fs.String("uri", "", "wgx://v1/... pairing string")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*uri) == "" {
		return errors.New("-uri is required")
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	store, _, err := client.OpenClientStore(filepath.Join(absData, "client.json"))
	if err != nil {
		return err
	}
	payload, err := store.ImportPairingURI(*uri)
	if err != nil {
		return err
	}
	fmt.Printf("Imported profile %q (%s -> %s:%d, route=%s, pins=%d)\n",
		payload.Name, payload.ClientIP, payload.Endpoint, payload.Port, payload.RouteMode, len(payload.Pins))
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data", defaultClientDataDir(), "client configuration directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(absData, "client.json")
	st, err := client.LoadExistingClientState(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("wgx-client is not initialized yet at %s (no client.json).\n", absData)
			return nil
		}
		return err
	}

	fmt.Printf("Config File   : %s\n", cfgPath)
	fmt.Printf("Interface     : %s\n", st.InterfaceName)
	fmt.Printf("Route Mode    : %s (Safe Connect=%v, KillSwitch=%v)\n", st.RouteMode, st.SafeConnect, st.KillSwitch)
	fmt.Printf("Web UI URL    : http://%s\n", st.WebListenAddr)
	fmt.Printf("Direct Login  : http://%s/?token=%s\n", st.WebListenAddr, st.UIToken)
	fmt.Printf("UI Token      : %s\n", st.UIToken)
	if st.Profile != nil {
		fmt.Printf("Profile       : %s (%s -> %s:%d)\n",
			st.Profile.Name, st.Profile.ClientIP, st.Profile.Endpoint, st.Profile.Port)
	} else {
		fmt.Println("Profile       : (none imported)")
	}
	return nil
}

func printUsage() {
	fmt.Print(`wgx-client - WGX Windows Client (WireGuardNT + Safe Connect + Split Tunnel + Web UI)

Usage:
  wgx-client run [-data DIR] [-no-tunnel] [-web-listen ADDR] [-tray]
  wgx-client tray [-data DIR] [-web-url URL]
  wgx-client service run [-data DIR]
  wgx-client service install [-data DIR]
  wgx-client service uninstall
  wgx-client import -uri "wgx://v1/..." [-data DIR]
  wgx-client status [-data DIR]
`)
}
