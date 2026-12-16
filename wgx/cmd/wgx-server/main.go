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

	"wgx/internal/server"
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
			return runWindowsService(defaultDataDir())
		}
		printUsage()
		return nil
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "service":
		return cmdService(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "reset-token":
		return cmdResetToken(args[1:])
	case "upstream-import":
		return cmdUpstreamImport(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func defaultDataDir() string {
	if pd := strings.TrimSpace(os.Getenv("ProgramData")); pd != "" {
		return filepath.Join(pd, "wgx-server")
	}
	return filepath.Join(".", "wgx-server-data")
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
	noTunnel := fs.Bool("no-tunnel", false, "run with in-memory tunnel mock (safe testing without drivers)")
	endpoint := fs.String("endpoint", "", "override public IP or domain written to state.json")
	rvListen := fs.String("rv-listen", "", "override HTTPS rendezvous listen address (e.g. 127.0.0.1:8443)")
	webListen := fs.String("web-listen", "", "override local Web UI listen address (e.g. 127.0.0.1:19090)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}

	rt, err := server.NewRuntime(server.RuntimeOptions{
		DataDir:                  absData,
		NoTunnel:                 *noTunnel,
		EndpointOverride:         *endpoint,
		RendezvousListenOverride: *rvListen,
		WebListenOverride:        *webListen,
	})
	if err != nil {
		return err
	}

	if err := rt.Start(context.Background()); err != nil {
		return err
	}

	st := rt.Store().Snapshot()
	fmt.Println("=======================================================")
	fmt.Println(" wgx-server running")
	fmt.Printf(" Data Dir       : %s\n", absData)
	fmt.Printf(" Web UI         : %s\n", rt.WebURL())
	fmt.Printf(" Admin Token    : %s\n", rt.AdminToken())
	fmt.Printf(" Rendezvous TLS : %s\n", rt.RendezvousAddr())
	fmt.Printf(" WG Listen Port : %d/udp (epoch=%d)\n", st.CurrentPort, st.Epoch)
	if *noTunnel {
		fmt.Println(" Tunnel Mode    : --no-tunnel (in-memory mock)")
	} else if st.Upstream.Enabled && st.Upstream.Profile != nil {
		fmt.Printf(" Tunnel Mode    : L3 Chained Dual-WGX -> %s (%s:%d, mtu=%d)\n",
			st.Upstream.Profile.Name, st.Upstream.Profile.Endpoint, st.Upstream.LastPort, st.Upstream.MTU)
	} else {
		fmt.Printf(" Tunnel Adapter : %s (%s)\n", st.InterfaceName, st.Subnet)
	}
	fmt.Println("=======================================================")

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nShutting down wgx-server...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return rt.Stop(ctx)
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("service subcommand requires one of: run, install, uninstall")
	}

	switch args[0] {
	case "run":
		fs := flag.NewFlagSet("service run", flag.ContinueOnError)
		dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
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
		dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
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
		return fmt.Errorf("unknown service action %q (want run, install, uninstall)", args[0])
	}
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	statePath := filepath.Join(absData, "state.json")
	st, err := server.LoadExistingState(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Printf("wgx-server is not initialized yet at %s (no state.json).\n", absData)
			return nil
		}
		return err
	}

	fmt.Printf("State File       : %s\n", statePath)
	fmt.Printf("Interface / Net  : %s (%s)\n", st.InterfaceName, st.Subnet)
	fmt.Printf("Public Endpoint  : %s\n", emptyFallback(st.PublicEndpoint, "(unset)"))
	fmt.Printf("WG Current Port  : %d/udp (epoch=%d)\n", st.CurrentPort, st.Epoch)
	fmt.Printf("Rendezvous Addr  : %s\n", st.RendezvousListenAddr)
	fmt.Printf("TLS Mode         : %s\n", st.TLS.Mode)
	fmt.Printf("Web UI URL       : http://%s\n", st.WebListenAddr)
	fmt.Printf("Admin Token      : %s\n", st.AdminToken)
	fmt.Printf("Peers Configured : %d\n", len(st.Peers))
	if st.Upstream.Enabled && st.Upstream.Profile != nil {
		fmt.Printf("Server Mode      : chained (L3 dual-WGX -> %s @ %s:%d, mtu=%d)\n",
			st.Upstream.Profile.Name, st.Upstream.Profile.Endpoint, st.Upstream.LastPort, st.Upstream.MTU)
	} else if st.Upstream.Profile != nil {
		fmt.Printf("Server Mode      : direct (Hop 2 %s configured but disabled)\n", st.Upstream.Profile.Endpoint)
	} else {
		fmt.Println("Server Mode      : direct (single-hop exit)")
	}
	return nil
}

func cmdUpstreamImport(args []string) error {
	fs := flag.NewFlagSet("upstream-import", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
	uri := fs.String("uri", "", "Hop 2 wgx://v1/... pairing URI")
	enable := fs.Bool("enable", true, "enable L3 chained dual-WGX mode immediately")
	mtu := fs.Uint("mtu", 1380, "upstream tunnel MTU (576..65535)")
	p2p := fs.Bool("p2p", false, "allow peer-to-peer forwarding between Hop 1 clients")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*uri) == "" {
		return errors.New("-uri is required (paste Hop 2 wgx://v1/... pairing string)")
	}
	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	store, _, err := server.OpenStateStore(filepath.Join(absData, "state.json"))
	if err != nil {
		return err
	}
	allowP2P := *p2p
	up, err := store.ImportUpstreamURI(*uri, *enable, uint32(*mtu), &allowP2P)
	if err != nil {
		return err
	}
	fmt.Printf("Imported Hop 2 upstream profile %q (%s:%d, enabled=%v, mtu=%d)\n",
		up.Profile.Name, up.Profile.Endpoint, up.Profile.Port, up.Enabled, up.MTU)
	fmt.Println("Note: if WgxServer service is already running, restart it or import via the Web UI for zero-downtime hot switch.")
	return nil
}

func cmdResetToken(args []string) error {
	fs := flag.NewFlagSet("reset-token", flag.ContinueOnError)
	dataDir := fs.String("data", defaultDataDir(), "server state and certificate directory")
	tokenVal := fs.String("token", "", "optional custom token (minimum 8 chars; empty generates random)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	store, _, err := server.OpenStateStore(filepath.Join(absData, "state.json"))
	if err != nil {
		return err
	}
	tok, err := store.ResetAdminToken(*tokenVal)
	if err != nil {
		return err
	}
	fmt.Printf("New Admin Token: %s\n", tok)
	fmt.Printf("Web UI URL     : http://%s\n", store.Snapshot().WebListenAddr)
	return nil
}

func emptyFallback(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func printUsage() {
	fmt.Print(`wgx-server - WGX WireGuard + HTTPS Rendezvous Server

Usage:
  wgx-server run [-data DIR] [-no-tunnel] [-endpoint HOST] [-rv-listen ADDR] [-web-listen ADDR]
  wgx-server service run [-data DIR]
  wgx-server service install [-data DIR]
  wgx-server service uninstall
  wgx-server status [-data DIR]
  wgx-server reset-token [-data DIR] [-token VALUE]
  wgx-server upstream-import -uri "wgx://v1/..." [-data DIR] [-enable] [-mtu 1380] [-p2p]
`)
}
