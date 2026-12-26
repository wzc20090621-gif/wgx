package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
)

func TestStateStoreLifecycleAndPairing(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, stateFileName)

	store, created, err := OpenStateStore(statePath)
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	if !created {
		t.Fatal("expected created=true on fresh directory")
	}

	st := store.Snapshot()
	if st.ServerPrivateKey == "" || st.ServerPublicKey == "" || len(st.AdminToken) < 16 {
		t.Fatalf("unexpected initial keys/token: %+v", st)
	}

	// Reload from disk preserves generated identity.
	reloaded, created2, err := OpenStateStore(statePath)
	if err != nil {
		t.Fatalf("reload OpenStateStore: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false when loading existing state.json")
	}
	if reloaded.Snapshot().ServerPublicKey != st.ServerPublicKey || reloaded.Snapshot().AdminToken != st.AdminToken {
		t.Fatal("reloaded state did not match persisted identity")
	}

	if _, err := store.Update(func(cur *ServerState) error {
		cur.PublicEndpoint = "203.0.113.10"
		cur.RendezvousListenAddr = ":8443"
		return nil
	}); err != nil {
		t.Fatalf("Update endpoint: %v", err)
	}

	p1, err := store.AddPeer("laptop", true)
	if err != nil {
		t.Fatalf("AddPeer laptop: %v", err)
	}
	if p1.Address != "10.254.0.2/32" || p1.PrivateKey == "" || p1.PresharedKey == "" {
		t.Fatalf("unexpected first peer: %+v", p1)
	}

	p2, err := store.AddPeer("phone", true)
	if err != nil {
		t.Fatalf("AddPeer phone: %v", err)
	}
	if p2.Address != "10.254.0.3/32" {
		t.Fatalf("second peer IP = %s, want 10.254.0.3/32", p2.Address)
	}

	// Duplicate name should fail cleanly without mutating state.
	if _, err := store.AddPeer("Laptop", true); err == nil {
		t.Fatal("expected duplicate device name to fail")
	}

	// Deleting p1 frees 10.254.0.2/32 for reuse.
	if _, err := store.DeletePeer(p1.ID); err != nil {
		t.Fatalf("DeletePeer: %v", err)
	}
	p3, err := store.AddPeer("tablet", true)
	if err != nil {
		t.Fatalf("AddPeer tablet: %v", err)
	}
	if p3.Address != "10.254.0.2/32" {
		t.Fatalf("reallocated peer IP = %s, want 10.254.0.2/32", p3.Address)
	}

	// Toggle disabled drops peer from BuildDeviceConfig.
	if _, err := store.SetPeerEnabled(p3.ID, false); err != nil {
		t.Fatalf("SetPeerEnabled false: %v", err)
	}
	devCfg, err := store.BuildDeviceConfig()
	if err != nil {
		t.Fatalf("BuildDeviceConfig: %v", err)
	}
	if len(devCfg.Peers) != 1 || devCfg.Peers[0].PublicKey.Base64() != p2.PublicKey {
		t.Fatalf("BuildDeviceConfig peers mismatch: %+v", devCfg.Peers)
	}

	// Build pairing payload & verify round-trip with self-signed SPKI pin.
	pins := []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
	payload, err := store.BuildPairingPayload(p2.ID, pins, PairingOptions{})
	if err != nil {
		t.Fatalf("BuildPairingPayload: %v", err)
	}
	if payload.RendezvousURL != "https://203.0.113.10:8443/" {
		t.Fatalf("RendezvousURL = %q, want https://203.0.113.10:8443/", payload.RendezvousURL)
	}
	uri, err := proto.EncodePairing(payload)
	if err != nil {
		t.Fatalf("EncodePairing: %v", err)
	}
	decoded, err := proto.DecodePairing(uri)
	if err != nil {
		t.Fatalf("DecodePairing: %v", err)
	}
	if decoded.ClientPrivateKey != p2.PrivateKey || decoded.PresharedKey != p2.PresharedKey || len(decoded.Pins) != 1 {
		t.Fatalf("decoded pairing mismatch: %+v", decoded)
	}

	// HidePeerPrivateKey prevents future pairing export until RotatePeerKeys is called.
	if _, err := store.HidePeerPrivateKey(p2.ID); err != nil {
		t.Fatalf("HidePeerPrivateKey: %v", err)
	}
	if _, err := store.BuildPairingPayload(p2.ID, pins, PairingOptions{}); err == nil {
		t.Fatal("expected BuildPairingPayload to fail when private key is hidden")
	}

	rotated, err := store.RotatePeerKeys(p2.ID)
	if err != nil {
		t.Fatalf("RotatePeerKeys: %v", err)
	}
	if rotated.KeyHidden || rotated.PrivateKey == "" || rotated.PublicKey == p2.PublicKey {
		t.Fatalf("RotatePeerKeys did not issue fresh keys: %+v", rotated)
	}
	if _, err := store.BuildPairingPayload(p2.ID, pins, PairingOptions{}); err != nil {
		t.Fatalf("BuildPairingPayload after RotatePeerKeys failed: %v", err)
	}
}

func TestRendezvousAuthDecoyAndReplay(t *testing.T) {
	store, _, err := OpenStateStore(filepath.Join(t.TempDir(), stateFileName))
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	peerA, err := store.AddPeer("peer-a", true)
	if err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	devCfg, err := store.BuildDeviceConfig()
	if err != nil {
		t.Fatalf("BuildDeviceConfig: %v", err)
	}
	memTunnel, err := NewMemoryTunnelBackend(devCfg)
	if err != nil {
		t.Fatalf("NewMemoryTunnelBackend: %v", err)
	}

	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	rv := NewRendezvousService(store, memTunnel, NewLogBuffer(100, false))
	rv.now = func() time.Time { return now }
	rv.portChecker = func(uint16) bool { return true }

	postForm := func(form url.Values) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		rv.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Non-root paths return 404.
	{
		req := httptest.NewRequest(http.MethodGet, "/admin", nil)
		rec := httptest.NewRecorder()
		rv.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET /admin status = %d, want 404", rec.Code)
		}
	}

	// GET / always renders decoy page with empty port.
	{
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		rv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", rec.Code)
		}
		port, epoch, _ := proto.ParsePage(rec.Body.String())
		if port != 0 || epoch != 0 {
			t.Fatalf("GET / leaked port=%d epoch=%d", port, epoch)
		}
	}

	srvPub, _ := proto.ParseKeyBase64(store.Snapshot().ServerPublicKey)
	privA, _ := proto.ParseKeyBase64(peerA.PrivateKey)
	pskA, _ := proto.ParseKeyBase64(peerA.PresharedKey)

	// Valid read-only POST returns current port and epoch.
	validForm, err := proto.BuildForm(privA, srvPub, pskA, "", now)
	if err != nil {
		t.Fatalf("BuildForm: %v", err)
	}
	code, body := postForm(validForm)
	if code != http.StatusOK {
		t.Fatalf("valid POST code = %d, want 200", code)
	}
	if port, epoch, _ := proto.ParsePage(body); port != 22180 || epoch != 1 {
		t.Fatalf("valid POST returned port=%d epoch=%d, want 22180/1", port, epoch)
	}

	// Replay of exact same form returns HTTP 200 decoy (port=0).
	code, body = postForm(validForm)
	if code != http.StatusOK {
		t.Fatalf("replay POST code = %d, want 200", code)
	}
	if port, _, _ := proto.ParsePage(body); port != 0 {
		t.Fatalf("replay should return decoy port 0, got %d", port)
	}

	// Wrong token returns decoy.
	badTokenForm, _ := proto.BuildForm(privA, srvPub, pskA, "", now)
	badTokenForm.Set("token", "AAAAAAAAAAAAAAAAAAAAAA")
	if _, body := postForm(badTokenForm); func() uint16 { p, _, _ := proto.ParsePage(body); return p }() != 0 {
		t.Fatal("wrong token did not return decoy")
	}

	// Timestamp outside +-60s returns decoy.
	expiredForm, _ := proto.BuildForm(privA, srvPub, pskA, "", now.Add(-120*time.Second))
	if _, body := postForm(expiredForm); func() uint16 { p, _, _ := proto.ParsePage(body); return p }() != 0 {
		t.Fatal("expired timestamp did not return decoy")
	}

	// Unknown peer returns decoy.
	strangerPriv, _ := proto.GeneratePrivateKey()
	unknownForm, _ := proto.BuildForm(strangerPriv, srvPub, proto.Key{}, "", now)
	if _, body := postForm(unknownForm); func() uint16 { p, _, _ := proto.ParsePage(body); return p }() != 0 {
		t.Fatal("unknown peer did not return decoy")
	}

	// Disabled peer returns decoy even with valid signature.
	if _, err := store.SetPeerEnabled(peerA.ID, false); err != nil {
		t.Fatalf("SetPeerEnabled: %v", err)
	}
	disabledForm, _ := proto.BuildForm(privA, srvPub, pskA, "", now)
	if _, body := postForm(disabledForm); func() uint16 { p, _, _ := proto.ParsePage(body); return p }() != 0 {
		t.Fatal("disabled peer did not return decoy")
	}
}

func TestRendezvousAntiStormRotation(t *testing.T) {
	store, _, err := OpenStateStore(filepath.Join(t.TempDir(), stateFileName))
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	peerA, err := store.AddPeer("peer-a", true)
	if err != nil {
		t.Fatalf("AddPeer A: %v", err)
	}
	peerB, err := store.AddPeer("peer-b", true)
	if err != nil {
		t.Fatalf("AddPeer B: %v", err)
	}

	devCfg, err := store.BuildDeviceConfig()
	if err != nil {
		t.Fatalf("BuildDeviceConfig: %v", err)
	}
	memTunnel, err := NewMemoryTunnelBackend(devCfg)
	if err != nil {
		t.Fatalf("NewMemoryTunnelBackend: %v", err)
	}

	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	rv := NewRendezvousService(store, memTunnel, NewLogBuffer(100, false))
	rv.now = func() time.Time { return now }
	rv.portChecker = func(uint16) bool { return true }
	rv.randIntn = func(int) int { return 0 }

	srvPub, _ := proto.ParseKeyBase64(store.Snapshot().ServerPublicKey)
	privA, _ := proto.ParseKeyBase64(peerA.PrivateKey)
	pskA, _ := proto.ParseKeyBase64(peerA.PresharedKey)
	pubB, _ := proto.ParseKeyBase64(peerB.PublicKey)
	privB, _ := proto.ParseKeyBase64(peerB.PrivateKey)
	pskB, _ := proto.ParseKeyBase64(peerB.PresharedKey)

	sendDown := func(priv, psk proto.Key) (uint16, int64, time.Duration) {
		form, fErr := proto.BuildForm(priv, srvPub, psk, "down", now)
		if fErr != nil {
			t.Fatalf("BuildForm: %v", fErr)
		}
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		rv.ServeHTTP(rec, req)
		return proto.ParsePage(rec.Body.String())
	}

	// Layer 1a: Peer B had handshake 15s ago with only 320B RX (DPI handshake-only trap) -> MUST NOT block rotation!
	// Verify first with a real active peer (4096B RX): Peer B blocks Peer A's rotation for the full 210s window.
	memTunnel.SetPeerHandshake(pubB, now.Add(-15*time.Second), 4096, 2048, netip.MustParseAddrPort("198.51.100.5:51820"))
	port, epoch, retry := sendDown(privA, pskA)
	if port != 22180 || epoch != 1 || retry != 0 {
		t.Fatalf("active gate failed to hold port: got port=%d epoch=%d retry=%v", port, epoch, retry)
	}
	if store.Snapshot().LastRotationUnix != 0 {
		t.Fatal("active gate block must not consume global LastRotationUnix")
	}

	// At 90s old (between 60s and 120s WireGuard rekey, still < 210s gate window), Peer B with growing RX MUST still hold the gate.
	now = now.Add(75 * time.Second)
	memTunnel.SetPeerHandshake(pubB, now.Add(-90*time.Second), 8192, 4096, netip.MustParseAddrPort("198.51.100.5:51820"))
	port, epoch, retry = sendDown(privA, pskA)
	if port != 22180 || epoch != 1 || retry != 0 {
		t.Fatalf("active gate prematurely expired at 90s (< 210s window): got port=%d epoch=%d retry=%v", port, epoch, retry)
	}

	// DPI handshake-only peer (fresh handshake 10s ago, only 320B RX < 1024B threshold) must NOT block Peer A's rotation!
	memTunnel.SetPeerHandshake(pubB, now.Add(-10*time.Second), 320, 180, netip.MustParseAddrPort("198.51.100.5:51820"))
	port, epoch, retry = sendDown(privA, pskA)
	if port == 22180 || port < 22000 || port > 22999 || epoch != 2 || retry != 0 {
		t.Fatalf("expected rotation when other peer is DPI handshake-only (rx=320B), got port=%d epoch=%d retry=%v", port, epoch, retry)
	}
	st := store.Snapshot()
	if st.CurrentPort != port || st.BadPorts[22180] <= now.Unix() {
		t.Fatalf("rotated state/blacklist unexpected: port=%d badPorts=%v", st.CurrentPort, st.BadPorts)
	}
	if live, err := memTunnel.Status(); err != nil || live.ListenPort != port {
		t.Fatalf("mock tunnel port = %d err=%v, want %d", live.ListenPort, err, port)
	}

	// Layer 2a: Immediate repeat from Peer A triggers per-peer cooldown (30s).
	port2, epoch2, retry2 := sendDown(privA, pskA)
	if port2 != port || epoch2 != epoch || retry2 != 30*time.Second {
		t.Fatalf("per-peer cooldown mismatch: port=%d epoch=%d retry=%v", port2, epoch2, retry2)
	}

	// Layer 2b: Peer B reports down 40s later -> per-peer OK, but global cooldown (300s) blocks it.
	now = now.Add(40 * time.Second)
	port3, epoch3, retry3 := sendDown(privB, pskB)
	if port3 != port || epoch3 != epoch || retry3 != 260*time.Second {
		t.Fatalf("global cooldown mismatch: port=%d epoch=%d retry=%v", port3, epoch3, retry3)
	}

	// Layer 3: Shrink pool to [22000..22002], block 22001, set current=22000 -> rotates to 22002 -> next rotation evicts oldest bad port 22000.
	if _, err := store.Update(func(cur *ServerState) error {
		cur.PortPoolStart = 22000
		cur.PortPoolEnd = 22002
		cur.BlockedPorts = []uint16{22001}
		cur.CurrentPort = 22000
		cur.BadPorts = map[uint16]int64{}
		return nil
	}); err != nil {
		t.Fatalf("shrink pool Update: %v", err)
	}
	_ = memTunnel.UpdateListenPort(22000)

	now = now.Add(400 * time.Second)
	pFirst, _, _ := sendDown(privB, pskB)
	if pFirst != 22002 {
		t.Fatalf("expected sole unblocked free port 22002, got %d", pFirst)
	}

	// Now 22000 is blacklisted and 22001 is permanently blocked; advancing past cooldown forces eviction of 22000.
	now = now.Add(400 * time.Second)
	pEvicted, _, _ := sendDown(privB, pskB)
	if pEvicted != 22000 {
		t.Fatalf("expected eviction of oldest bad port 22000 (skipping blocked 22001), got %d", pEvicted)
	}

	// Layer 4: Driver UpdateListenPort error and readback mismatch leave state & tunnel rolled back.
	prevEpoch := store.Snapshot().Epoch
	now = now.Add(400 * time.Second)
	memTunnel.SetUpdatePortError(errors.New("simulated ioctl failure"))
	pFail, epochFail, retryFail := sendDown(privA, pskA)
	if pFail != 22000 || epochFail != prevEpoch || retryFail != 30*time.Second {
		t.Fatalf("driver error did not preserve old state: port=%d epoch=%d retry=%v", pFail, epochFail, retryFail)
	}
	memTunnel.SetUpdatePortError(nil)

	wrongPort := uint16(29999)
	memTunnel.SetReadbackPortOverride(&wrongPort)
	now = now.Add(400 * time.Second)
	if _, _, _, fErr := rv.ForceRotate("readback-test"); fErr == nil {
		t.Fatal("expected ForceRotate to fail on readback port mismatch")
	}
	memTunnel.SetReadbackPortOverride(nil)
	if live, _ := memTunnel.Status(); live.ListenPort != 22000 {
		t.Fatalf("rollback failed: mock tunnel left at %d, want 22000", live.ListenPort)
	}
}

func TestWebAPIAndLiveTLSHotSwap(t *testing.T) {
	dir := t.TempDir()
	rt, err := NewRuntime(RuntimeOptions{
		DataDir:                  dir,
		NoTunnel:                 true,
		RendezvousListenOverride: "127.0.0.1:0",
		WebListenOverride:        "127.0.0.1:0",
		PortChecker:              func(uint16) bool { return true },
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	if err := rt.Start(context.Background()); err != nil {
		t.Fatalf("Runtime.Start: %v", err)
	}
	defer rt.Stop(context.Background())

	webBase := rt.WebURL()
	rvAddr := rt.RendezvousAddr()

	// Unauthenticated request returns 401.
	unauthResp, err := http.Get(webBase + "/api/status")
	if err != nil {
		t.Fatalf("unauthenticated GET /api/status: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/status code = %d, want 401", unauthResp.StatusCode)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	webClient := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	doJSON := func(method, path string, body any, csrf bool) (int, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, rErr := http.NewRequest(method, webBase+path, r)
		if rErr != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, rErr)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf {
			req.Header.Set("X-WGX-CSRF", "1")
		}
		resp, err := webClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// Cookie login.
	code, _ := doJSON(http.MethodPost, "/api/login", map[string]string{"token": rt.AdminToken()}, false)
	if code != http.StatusOK {
		t.Fatalf("login code = %d, want 200", code)
	}

	// Cookie-authenticated mutation WITHOUT X-WGX-CSRF must return 403.
	code, _ = doJSON(http.MethodPost, "/api/rotate", nil, false)
	if code != http.StatusForbidden {
		t.Fatalf("missing CSRF POST /api/rotate code = %d, want 403", code)
	}

	// Configure PublicEndpoint + RendezvousPublicURL using live ephemeral test port.
	code, raw := doJSON(http.MethodPost, "/api/settings", map[string]any{
		"publicEndpoint":       "127.0.0.1",
		"rendezvousPublicUrl":  "https://" + rvAddr + "/",
		"rendezvousListenAddr": rvAddr,
		"portPoolStart":        22000,
		"portPoolEnd":          22999,
		"blockedPorts":         []uint16{11180},
		"badPortTtlSec":        86400,
		"rotationCooldownSec":  300,
		"perPeerCooldownSec":   30,
		"activeGateEnabled":    true,
		"activeGateSec":        60,
		"defaultRouteMode":     "exclude_lan",
		"dns":                  []string{"1.1.1.1"},
	}, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/settings failed (%d): %s", code, string(raw))
	}

	// Create peer via API -> receives wgx:// pairing URI and PNG QR data URL.
	code, raw = doJSON(http.MethodPost, "/api/peers", map[string]any{"name": "win-test", "usePsk": true}, true)
	if code != http.StatusCreated {
		t.Fatalf("POST /api/peers failed (%d): %s", code, string(raw))
	}
	var createRes struct {
		Peer struct {
			ID string `json:"id"`
		} `json:"peer"`
		Pairing struct {
			URI       string `json:"uri"`
			QRDataURL string `json:"qrDataUrl"`
		} `json:"pairing"`
	}
	if err := json.Unmarshal(raw, &createRes); err != nil {
		t.Fatalf("decode create peer response: %v", err)
	}
	if !strings.HasPrefix(createRes.Pairing.URI, proto.PairingPrefix) ||
		!strings.HasPrefix(createRes.Pairing.QRDataURL, "data:image/png;base64,") {
		t.Fatalf("unexpected pairing response: %+v", createRes.Pairing)
	}
	pairing, err := proto.DecodePairing(createRes.Pairing.URI)
	if err != nil {
		t.Fatalf("DecodePairing from Web API: %v", err)
	}

	// Call the live HTTPS rendezvous endpoint using the SPKI pin from the pairing payload.
	rvPostWithPins := func(pins []string) error {
		cPriv, _ := proto.ParseKeyBase64(pairing.ClientPrivateKey)
		sPub, _ := proto.ParseKeyBase64(pairing.ServerPublicKey)
		psk, _ := proto.ParseKeyBase64(pairing.PresharedKey)
		form, fErr := proto.BuildForm(cPriv, sPub, psk, "", time.Now())
		if fErr != nil {
			return fErr
		}
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   tlsmanager.ClientTLSConfig("127.0.0.1", pins),
				DisableKeepAlives: true,
			},
		}
		resp, postErr := client.PostForm(pairing.RendezvousURL, form)
		if postErr != nil {
			return postErr
		}
		defer resp.Body.Close()
		bodyBytes, _ := io.ReadAll(resp.Body)
		port, _, _ := proto.ParsePage(string(bodyBytes))
		if port == 0 {
			return errors.New("rendezvous returned decoy port 0")
		}
		return nil
	}

	if err := rvPostWithPins(pairing.Pins); err != nil {
		t.Fatalf("live pinned HTTPS rendezvous failed: %v", err)
	}
	if err := rvPostWithPins([]string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}); err == nil {
		t.Fatal("expected live rendezvous to fail with wrong pin")
	}

	// Hot-swap TLS to a new self-signed cert -> old pin fails, new pin immediately works on SAME listener.
	code, raw = doJSON(http.MethodPost, "/api/tls/selfsigned", map[string]any{"hosts": []string{"127.0.0.1"}}, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/tls/selfsigned failed (%d): %s", code, string(raw))
	}
	var tlsRes struct {
		ActivePins []string            `json:"activePins"`
		Info       tlsmanager.CertInfo `json:"info"`
	}
	if err := json.Unmarshal(raw, &tlsRes); err != nil || len(tlsRes.ActivePins) != 1 {
		t.Fatalf("unexpected tls/selfsigned response: %s (%v)", string(raw), err)
	}
	if tlsRes.ActivePins[0] == pairing.Pins[0] {
		t.Fatal("expected regenerated self-signed cert to produce a new SPKI pin")
	}
	if err := rvPostWithPins(pairing.Pins); err == nil {
		t.Fatal("expected old SPKI pin to fail after live TLS hot-swap")
	}
	if err := rvPostWithPins(tlsRes.ActivePins); err != nil {
		t.Fatalf("expected new SPKI pin to succeed after hot-swap: %v", err)
	}

	// Hot-swap TLS to an imported PEM cert -> new pin immediately served.
	certPEM, keyPEM, _, impInfo, err := tlsmanager.GenerateSelfSigned([]string{"127.0.0.1", "localhost"}, 1)
	if err != nil {
		t.Fatalf("GenerateSelfSigned helper: %v", err)
	}
	code, raw = doJSON(http.MethodPost, "/api/tls/import-pem", map[string]string{
		"certPem": string(certPEM),
		"keyPem":  string(keyPEM),
	}, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/tls/import-pem failed (%d): %s", code, string(raw))
	}
	if err := rvPostWithPins([]string{impInfo.SPKIPin}); err != nil {
		t.Fatalf("live listener did not serve hot-imported PEM cert: %v", err)
	}

	// Switch to ACME mode via API -> state & CertInfo updated.
	code, raw = doJSON(http.MethodPost, "/api/tls/acme", map[string]string{
		"domain": "vpn.example.com",
		"email":  "ops@example.com",
	}, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/tls/acme failed (%d): %s", code, string(raw))
	}
	if !strings.Contains(string(raw), "vpn.example.com") {
		t.Fatalf("ACME response missing domain: %s", string(raw))
	}

	// Manual force-rotate via API + hide/rotate peer keys + audit log check.
	code, raw = doJSON(http.MethodPost, "/api/rotate", nil, true)
	if code != http.StatusOK {
		t.Fatalf("POST /api/rotate failed (%d): %s", code, string(raw))
	}
	code, _ = doJSON(http.MethodPost, "/api/peers/"+createRes.Peer.ID+"/hide-key", nil, true)
	if code != http.StatusOK {
		t.Fatalf("POST hide-key code = %d, want 200", code)
	}
	code, _ = doJSON(http.MethodPost, "/api/peers/"+createRes.Peer.ID+"/rotate-keys", nil, true)
	if code != http.StatusOK {
		t.Fatalf("POST rotate-keys code = %d, want 200", code)
	}

	code, raw = doJSON(http.MethodGet, "/api/logs?limit=50", nil, false)
	if code != http.StatusOK || !strings.Contains(string(raw), "manual-web-ui") {
		t.Fatalf("GET /api/logs missing audit entry (%d): %s", code, string(raw))
	}
}
