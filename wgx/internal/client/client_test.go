package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wgx/internal/server"
	"wgx/pkg/proto"
	"wgx/pkg/route"
)

func startTestServerAndPairing(t *testing.T, deviceName string) (*server.Runtime, string, proto.PairingPayload) {
	t.Helper()
	srvDir := t.TempDir()
	rt, err := server.NewRuntime(server.RuntimeOptions{
		DataDir:                  srvDir,
		NoTunnel:                 true,
		RendezvousListenOverride: "127.0.0.1:0",
		WebListenOverride:        "127.0.0.1:0",
		PortChecker:              func(uint16) bool { return true },
	})
	if err != nil {
		t.Fatalf("server.NewRuntime: %v", err)
	}
	if err := rt.Start(context.Background()); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() { _ = rt.Stop(context.Background()) })

	rvURL := "https://" + rt.RendezvousAddr() + "/"
	if _, err := rt.Store().Update(func(st *server.ServerState) error {
		st.PublicEndpoint = "127.0.0.1"
		st.RendezvousPublicURL = rvURL
		return nil
	}); err != nil {
		t.Fatalf("update server store: %v", err)
	}

	peer, err := rt.Store().AddPeer(deviceName, true)
	if err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	devCfg, err := rt.Store().BuildDeviceConfig()
	if err != nil {
		t.Fatalf("BuildDeviceConfig: %v", err)
	}
	if err := rt.Tunnel().ApplyConfig(devCfg); err != nil {
		t.Fatalf("server Tunnel.ApplyConfig: %v", err)
	}

	payload, err := rt.Store().BuildPairingPayload(peer.ID, rt.TLSManager().ActivePins(), server.PairingOptions{})
	if err != nil {
		t.Fatalf("BuildPairingPayload: %v", err)
	}
	uri, err := proto.EncodePairing(payload)
	if err != nil {
		t.Fatalf("EncodePairing: %v", err)
	}
	return rt, uri, payload
}

func TestClientStoreImportAndRoutePreview(t *testing.T) {
	dir := t.TempDir()
	_, uri, pairing := startTestServerAndPairing(t, "laptop-1")

	ctrl, err := NewController(ControllerOptions{
		DataDir:  dir,
		NoTunnel: true,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	imported, err := ctrl.ImportURI(uri)
	if err != nil {
		t.Fatalf("ImportURI: %v", err)
	}
	if imported.ClientIP != pairing.ClientIP || len(imported.Pins) == 0 {
		t.Fatalf("imported profile mismatch: %+v", imported)
	}

	// Verify reload from disk keeps imported profile.
	reloaded, _, err := OpenClientStore(filepath.Join(dir, clientStateFileName))
	if err != nil {
		t.Fatalf("reload OpenClientStore: %v", err)
	}
	if reloaded.Snapshot().Profile == nil || reloaded.Snapshot().Profile.Name != "laptop-1" {
		t.Fatalf("reloaded profile missing: %+v", reloaded.Snapshot().Profile)
	}

	// Global route preview includes 0.0.0.0/0.
	globalRoutes, err := ctrl.PreviewRoutes(RoutingUpdate{RouteMode: proto.RouteModeGlobal})
	if err != nil || len(globalRoutes) != 1 || globalRoutes[0] != "0.0.0.0/0" {
		t.Fatalf("globalRoutes = %v err=%v, want [0.0.0.0/0]", globalRoutes, err)
	}

	// ExcludeLAN drops 192.168.0.0/16 & 10.0.0.0/8 except preserves 10.254.0.0/24.
	exclRoutes, err := ctrl.PreviewRoutes(RoutingUpdate{RouteMode: proto.RouteModeExcludeLAN})
	if err != nil {
		t.Fatalf("PreviewRoutes exclude_lan: %v", err)
	}
	var exclPrefixes []netip.Prefix
	for _, r := range exclRoutes {
		exclPrefixes = append(exclPrefixes, netip.MustParsePrefix(r))
	}
	if !route.ContainsAddr(exclPrefixes, netip.MustParseAddr("10.254.0.1")) {
		t.Fatal("exclude_lan must preserve server VPN subnet 10.254.0.1")
	}
	if route.ContainsAddr(exclPrefixes, netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("exclude_lan must exclude 192.168.1.1")
	}
	if !route.ContainsAddr(exclPrefixes, netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("exclude_lan must route public IP 8.8.8.8")
	}

	// Custom only mode includes VPN subnet + configured CIDRs only.
	onlyRoutes, err := ctrl.PreviewRoutes(RoutingUpdate{
		RouteMode:   proto.RouteModeCustom,
		CustomMode:  route.CustomModeOnly,
		CustomCIDRs: []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("PreviewRoutes custom only: %v", err)
	}
	var onlyPrefixes []netip.Prefix
	for _, r := range onlyRoutes {
		onlyPrefixes = append(onlyPrefixes, netip.MustParsePrefix(r))
	}
	if !route.ContainsAddr(onlyPrefixes, netip.MustParseAddr("198.51.100.5")) ||
		route.ContainsAddr(onlyPrefixes, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("unexpected custom-only routes: %v", onlyRoutes)
	}
}

func TestSafeConnectSuccessAndLiveServerPairing(t *testing.T) {
	srvRT, uri, _ := startTestServerAndPairing(t, "win-main")

	// Rotate server port BEFORE client connects so client must align via pre-flight 443 lookup.
	_, rotatedPort, _, err := srvRT.Rendezvous().ForceRotate("pre-connect-shift")
	if err != nil {
		t.Fatalf("ForceRotate: %v", err)
	}

	mockTunnel := NewMemoryClientTunnel()
	// Deliver fresh handshake quickly so Safe Connect Phase 1 verifies & promotes cleanly.
	go func() {
		for {
			phase1, _, _, _, _, _ := mockTunnel.SnapshotState()
			if phase1 {
				mockTunnel.SimulateHandshake(time.Now().UTC(), 1200, 800)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	ctrl, err := NewController(ControllerOptions{
		DataDir:                    t.TempDir(),
		NoTunnel:                   true,
		TunnelFactory:              func() ClientTunnelBackend { return mockTunnel },
		SafeConnectTimeoutOverride: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if _, err := ctrl.ImportURI(uri); err != nil {
		t.Fatalf("ImportURI: %v", err)
	}

	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer ctrl.Disconnect()

	st := ctrl.Status()
	if st.ConnectionState != StateConnected {
		t.Fatalf("ConnectionState = %s, want connected (err=%q)", st.ConnectionState, st.LastError)
	}
	if st.ActivePort != rotatedPort {
		t.Fatalf("ActivePort = %d, want pre-flight aligned port %d", st.ActivePort, rotatedPort)
	}
	if st.LastLookup == nil || st.LastLookup.Status != "ok" {
		t.Fatalf("LastLookup = %+v, want ok", st.LastLookup)
	}

	phase1, phase2, _, routes, ep, _ := mockTunnel.SnapshotState()
	if !phase1 || !phase2 || ep.Port() != rotatedPort {
		t.Fatalf("tunnel state invalid: p1=%v p2=%v ep=%s", phase1, phase2, ep)
	}
	if !route.ContainsAddr(routes, netip.MustParseAddr("1.1.1.1")) ||
		route.ContainsAddr(routes, netip.MustParseAddr("192.168.10.1")) {
		t.Fatalf("exclude_lan Phase 2 routes incorrect: %v", routes)
	}

	// Hot-switch route mode to global while connected.
	err = ctrl.SaveRouting(RoutingUpdate{
		RouteMode:             proto.RouteModeGlobal,
		CustomMode:            route.CustomModeBypass,
		CustomExcludeLAN:      true,
		SafeConnect:           true,
		SafeConnectTimeoutSec: 5,
		KillSwitch:            true,
	})
	if err != nil {
		t.Fatalf("SaveRouting global: %v", err)
	}
	_, _, ks, routesAfter, _, _ := mockTunnel.SnapshotState()
	if !ks || len(routesAfter) != 1 || routesAfter[0] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("global hot-switch failed: ks=%v routes=%v", ks, routesAfter)
	}
}

func TestSafeConnectProtectsNetworkAndAutoHealsOnRotation(t *testing.T) {
	srvRT, uri, _ := startTestServerAndPairing(t, "win-heal")

	mockTunnel := NewMemoryClientTunnel()
	ctrl, err := NewController(ControllerOptions{
		DataDir:                    t.TempDir(),
		NoTunnel:                   true,
		TunnelFactory:              func() ClientTunnelBackend { return mockTunnel },
		SafeConnectTimeoutOverride: 250 * time.Millisecond,
		RendezvousTiming: RendezvousTiming{
			TickInterval:   80 * time.Millisecond,
			UnhealthyAfter: 150 * time.Millisecond,
			StartupGrace:   150 * time.Millisecond,
			RefreshGap:     10 * time.Second,
			MinReportGap:   150 * time.Millisecond,
			BaseBackoff:    150 * time.Millisecond,
			MaxBackoff:     500 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if _, err := ctrl.ImportURI(uri); err != nil {
		t.Fatalf("ImportURI: %v", err)
	}

	// Connect while no handshake arrives -> Safe Connect MUST protect physical default routes.
	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer ctrl.Disconnect()

	st := ctrl.Status()
	if st.ConnectionState != StateSafeProtected {
		t.Fatalf("expected ConnectionState=safe_protected when handshake times out, got %s", st.ConnectionState)
	}
	phase1, phase2, ks, routes, initialEP, _ := mockTunnel.SnapshotState()
	if !phase1 || phase2 || ks {
		t.Fatalf("Safe Connect leaked Phase 2/killswitch: p1=%v p2=%v ks=%v", phase1, phase2, ks)
	}
	if len(routes) != 1 || routes[0] != netip.MustParsePrefix("10.254.0.0/24") {
		t.Fatalf("Safe Connect must restrict Phase 1 to VPN subnet only, got %v", routes)
	}

	// Wait for the background monitor to detect unhealthy handshake and self-heal via ReportDown -> server rotates port.
	deadline := time.Now().Add(4 * time.Second)
	var healedPort uint16
	for time.Now().Before(deadline) {
		_, _, _, _, epNow, _ := mockTunnel.SnapshotState()
		if epNow.Port() != 0 && epNow.Port() != initialEP.Port() {
			healedPort = epNow.Port()
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if healedPort == 0 || healedPort != srvRT.Store().Snapshot().CurrentPort {
		t.Fatalf("monitor failed to rotate and apply new port: healed=%d server=%d",
			healedPort, srvRT.Store().Snapshot().CurrentPort)
	}

	// Simulate handshake succeeding on the healed UDP port -> controller must auto-promote to connected!
	mockTunnel.SimulateHandshake(time.Now().UTC(), 500, 400)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Status().ConnectionState == StateConnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if ctrl.Status().ConnectionState != StateConnected {
		t.Fatalf("expected auto-promotion to StateConnected after healed handshake, got %s", ctrl.Status().ConnectionState)
	}
	_, phase2Now, _, routesNow, _, _ := mockTunnel.SnapshotState()
	if !phase2Now || len(routesNow) <= 1 {
		t.Fatalf("expected Phase 2 split routes after auto-promotion, got p2=%v routes=%v", phase2Now, routesNow)
	}
}

func TestClientWebAPIAutoLoginCSRFAndDiagnosticsRedaction(t *testing.T) {
	_, uri, pairing := startTestServerAndPairing(t, "win-web")

	mockTunnel := NewMemoryClientTunnel()
	rt, err := NewRuntime(ControllerOptions{
		DataDir:                    t.TempDir(),
		NoTunnel:                   true,
		WebListenOverride:          "127.0.0.1:0",
		TunnelFactory:              func() ClientTunnelBackend { return mockTunnel },
		SafeConnectTimeoutOverride: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if err := rt.Start(context.Background()); err != nil {
		t.Fatalf("Runtime.Start: %v", err)
	}
	defer rt.Stop(context.Background())

	baseURL := rt.WebURL()

	// Unauthenticated /api/status must return 401.
	resp, err := http.Get(baseURL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/status = %d, want 401", resp.StatusCode)
	}

	// Tray deep-link GET /?token=<UIToken> must set session cookie and strip ?token via redirect.
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	loginResp, err := cli.Get(baseURL + "/?token=" + rt.UIToken())
	if err != nil {
		t.Fatalf("GET /?token=...: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginResp.Request.URL.RawQuery != "" {
		t.Fatalf("tray auto-login unexpected final response: code=%d url=%s", loginResp.StatusCode, loginResp.Request.URL.String())
	}

	doJSON := func(method, path string, body any, csrf bool) (int, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, baseURL+path, r)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf {
			req.Header.Set("X-WGX-CSRF", "1")
		}
		res, err := cli.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, raw
	}

	// Mutating cookie request WITHOUT X-WGX-CSRF must return 403.
	code, _ := doJSON(http.MethodPost, "/api/import", map[string]string{"uri": uri}, false)
	if code != http.StatusForbidden {
		t.Fatalf("missing CSRF /api/import = %d, want 403", code)
	}

	// Import pairing string WITH CSRF header.
	code, raw := doJSON(http.MethodPost, "/api/import", map[string]string{"uri": uri}, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/import = %d: %s", code, string(raw))
	}

	// Route preview API.
	code, raw = doJSON(http.MethodPost, "/api/routing/preview", RoutingUpdate{RouteMode: proto.RouteModeGlobal}, true)
	if code != http.StatusOK || !strings.Contains(string(raw), "0.0.0.0/0") {
		t.Fatalf("POST /api/routing/preview = %d: %s", code, string(raw))
	}

	// Trigger handshake before connect & verify connect succeeds.
	go func() {
		for {
			phase1, _, _, _, _, _ := mockTunnel.SnapshotState()
			if phase1 {
				mockTunnel.SimulateHandshake(time.Now().UTC(), 2048, 1024)
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	code, raw = doJSON(http.MethodPost, "/api/connect", nil, true)
	if code != http.StatusOK || !strings.Contains(string(raw), `"connectionState":"connected"`) {
		t.Fatalf("POST /api/connect = %d: %s", code, string(raw))
	}

	// Diagnostics bundle MUST redact ClientPrivateKey, PresharedKey, and UIToken!
	code, raw = doJSON(http.MethodGet, "/api/diagnostics", nil, false)
	if code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics = %d: %s", code, string(raw))
	}
	diagText := string(raw)
	if strings.Contains(diagText, pairing.ClientPrivateKey) ||
		strings.Contains(diagText, pairing.PresharedKey) ||
		strings.Contains(diagText, rt.UIToken()) {
		t.Fatalf("diagnostics JSON leaked sensitive secret! payload=%s", diagText)
	}

	// Emergency recover cleanly shuts down tunnel & calls EmergencyResetRoutes.
	code, raw = doJSON(http.MethodPost, "/api/recover", nil, true)
	if code != http.StatusOK || !strings.Contains(string(raw), `"connectionState":"disconnected"`) {
		t.Fatalf("POST /api/recover = %d: %s", code, string(raw))
	}
	_, _, _, _, _, resets := mockTunnel.SnapshotState()
	if resets < 1 {
		t.Fatalf("expected EmergencyResetRoutes count >= 1, got %d", resets)
	}
}

func TestDPIBlackholeTriggersAutoFallbackToTLS443(t *testing.T) {
	_, uri, _ := startTestServerAndPairing(t, "win-dpi-fallback")

	mockTunnel := NewMemoryClientTunnel()
	ctrl, err := NewController(ControllerOptions{
		DataDir:                    t.TempDir(),
		NoTunnel:                   true,
		TunnelFactory:              func() ClientTunnelBackend { return mockTunnel },
		SafeConnectTimeoutOverride: 2 * time.Second,
		RendezvousTiming: RendezvousTiming{
			TickInterval:       60 * time.Millisecond,
			UnhealthyAfter:     180 * time.Second, // Healthy handshake window > 120s rekey
			StartupGrace:       100 * time.Millisecond,
			RefreshGap:         10 * time.Second,
			MinReportGap:       100 * time.Millisecond,
			BaseBackoff:        100 * time.Millisecond,
			MaxBackoff:         500 * time.Millisecond,
			DPIBlackholeWindow: 120 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if _, err := ctrl.ImportURI(uri); err != nil {
		t.Fatalf("ImportURI: %v", err)
	}

	// Simulate initial WireGuard handshake succeeding (180B RX, 148B TX), then DPI blackholing UDP:
	// TX keeps growing while RX stays frozen at 180B despite fresh handshake!
	go func() {
		for {
			phase1, _, _, _, _, _ := mockTunnel.SnapshotState()
			if phase1 {
				mockTunnel.SimulateHandshake(time.Now().UTC(), 180, 148)
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		for i := 1; i <= 15; i++ {
			time.Sleep(45 * time.Millisecond)
			mockTunnel.SimulateHandshake(time.Now().UTC(), 180, uint64(148+i*500))
		}
	}()

	if err := ctrl.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer ctrl.Disconnect()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Status().ActiveTransport == "tls443" {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("expected auto-fallback to tls443 on post-handshake DPI blackhole, got ActiveTransport=%q", ctrl.Status().ActiveTransport)
}
