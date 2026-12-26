package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
	"wgx/pkg/wgnt"
	serverweb "wgx/web/server"
)

const (
	sessionCookieName = "wgx_srv_session"
	sessionTTL        = 24 * time.Hour
	maxUploadBytes    = 4 << 20
	onlineWindow      = 180 * time.Second
)

// WebHooks allows the runtime orchestrator to react to configuration changes triggered from the Web UI.
type WebHooks struct {
	OnRendezvousRebind        func(rvListenAddr, httpChallengeAddr string) error
	OnFirewallSync            func(portStart, portEnd uint16, rvListenAddr string)
	GetTunnelError            func() string
	IsNoTunnel                func() bool
	EffectiveRVAddr           func() string
	GetServerMode             func() string
	GetUpstreamStatus         func() UpstreamStatusSnapshot
	OnUpstreamReconfigure     func() error
	OnUpstreamSettingsUpdated func(mtu uint32, allowP2P bool) error
	OnUpstreamSync            func(ctx context.Context) (UpstreamLookupResult, error)
	OnObfsPolicyChanged       func() error
	GetTransportStatus        func() TransportStatusSnapshot
	LookupTLSBridgeSession    func(localPort uint16) (remoteAddr string, ok bool)
}

// WebServer serves the embedded management SPA and authenticated JSON REST API.
type WebServer struct {
	store  *StateStore
	tlsMgr *tlsmanager.Manager
	tunnel TunnelBackend
	rv     *RendezvousService
	netNat NetNatManager
	logs   *LogBuffer
	hooks  WebHooks

	sessMu   sync.Mutex
	sessions map[string]time.Time
	mux      *http.ServeMux
}

// NewWebServer constructs a WebServer with routes wired to store, tlsMgr, tunnel, rv, netNat, and logs.
func NewWebServer(
	store *StateStore,
	tlsMgr *tlsmanager.Manager,
	tunnel TunnelBackend,
	rv *RendezvousService,
	netNat NetNatManager,
	logs *LogBuffer,
	hooks WebHooks,
) *WebServer {
	if netNat == nil {
		netNat = &NoopNetNatManager{}
	}
	ws := &WebServer{
		store:    store,
		tlsMgr:   tlsMgr,
		tunnel:   tunnel,
		rv:       rv,
		netNat:   netNat,
		logs:     logs,
		hooks:    hooks,
		sessions: make(map[string]time.Time),
	}
	ws.mux = ws.buildMux()
	return ws
}

// Handler returns the root http.Handler enforcing auth and CSRF checks on protected API routes.
func (w *WebServer) Handler() http.Handler {
	return w.mux
}

func (w *WebServer) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	staticFS := fs.FS(serverweb.Assets)
	fileServer := http.FileServer(http.FS(staticFS))
	mux.Handle("GET /", fileServer)

	mux.HandleFunc("GET /api/auth/check", w.handleAuthCheck)
	mux.HandleFunc("POST /api/login", w.handleLogin)
	mux.HandleFunc("POST /api/logout", w.handleLogout)

	mux.Handle("GET /api/status", w.requireAuth(w.handleStatus))
	mux.Handle("GET /api/peers", w.requireAuth(w.handleListPeers))
	mux.Handle("POST /api/peers", w.requireAuth(w.handleCreatePeer))
	mux.Handle("POST /api/peers/{id}/toggle", w.requireAuth(w.handleTogglePeer))
	mux.Handle("DELETE /api/peers/{id}", w.requireAuth(w.handleDeletePeer))
	mux.Handle("POST /api/peers/{id}/pairing", w.requireAuth(w.handlePeerPairing))
	mux.Handle("POST /api/peers/{id}/hide-key", w.requireAuth(w.handleHidePeerKey))
	mux.Handle("POST /api/peers/{id}/rotate-keys", w.requireAuth(w.handleRotatePeerKeys))

	mux.Handle("GET /api/tls", w.requireAuth(w.handleGetTLS))
	mux.Handle("POST /api/tls/selfsigned", w.requireAuth(w.handleTLSSelfSigned))
	mux.Handle("POST /api/tls/import-pem", w.requireAuth(w.handleTLSImportPEM))
	mux.Handle("POST /api/tls/import-pfx", w.requireAuth(w.handleTLSImportPFX))
	mux.Handle("POST /api/tls/acme", w.requireAuth(w.handleTLSACME))

	mux.Handle("GET /api/settings", w.requireAuth(w.handleGetSettings))
	mux.Handle("POST /api/settings", w.requireAuth(w.handleSaveSettings))
	mux.Handle("POST /api/rotate", w.requireAuth(w.handleForceRotate))
	mux.Handle("POST /api/netnat/ensure", w.requireAuth(w.handleEnsureNetNat))
	mux.Handle("GET /api/logs", w.requireAuth(w.handleGetLogs))

	mux.Handle("GET /api/upstream", w.requireAuth(w.handleGetUpstream))
	mux.Handle("POST /api/upstream/import", w.requireAuth(w.handleImportUpstream))
	mux.Handle("POST /api/upstream/toggle", w.requireAuth(w.handleToggleUpstream))
	mux.Handle("POST /api/upstream/settings", w.requireAuth(w.handleUpstreamSettings))
	mux.Handle("POST /api/upstream/sync", w.requireAuth(w.handleSyncUpstream))
	mux.Handle("DELETE /api/upstream", w.requireAuth(w.handleClearUpstream))
	return mux
}

func (w *WebServer) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		st := w.store.Snapshot()

		if hdrTok := strings.TrimSpace(r.Header.Get("X-WGX-Token")); hdrTok != "" {
			if constantTimeEqual(hdrTok, st.AdminToken) {
				next(rw, r)
				return
			}
			writeError(rw, http.StatusUnauthorized, "invalid admin token")
			return
		}

		if w.hasValidSession(r) {
			if isMutatingMethod(r.Method) && r.Header.Get("X-WGX-CSRF") != "1" {
				writeError(rw, http.StatusForbidden, "missing X-WGX-CSRF header")
				return
			}
			next(rw, r)
			return
		}

		writeError(rw, http.StatusUnauthorized, "authentication required")
	})
}

func (w *WebServer) handleAuthCheck(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	st := w.store.Snapshot()
	hdrTok := strings.TrimSpace(r.Header.Get("X-WGX-Token"))
	authed := (hdrTok != "" && constantTimeEqual(hdrTok, st.AdminToken)) || w.hasValidSession(r)
	writeJSON(rw, http.StatusOK, map[string]bool{"authenticated": authed})
}

func (w *WebServer) handleLogin(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	st := w.store.Snapshot()
	if !constantTimeEqual(strings.TrimSpace(req.Token), st.AdminToken) {
		if w.logs != nil {
			w.logs.Warn("web", "failed Web UI login attempt from %s", r.RemoteAddr)
		}
		writeError(rw, http.StatusUnauthorized, "Admin Token 不正确")
		return
	}

	sid, err := randomHex(24)
	if err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	w.sessMu.Lock()
	for k, exp := range w.sessions {
		if !exp.After(now) {
			delete(w.sessions, k)
		}
	}
	w.sessions[sid] = now.Add(sessionTTL)
	w.sessMu.Unlock()

	http.SetCookie(rw, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(rw, http.StatusOK, map[string]bool{"authenticated": true})
}

func (w *WebServer) handleLogout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		w.sessMu.Lock()
		delete(w.sessions, c.Value)
		w.sessMu.Unlock()
	}
	http.SetCookie(rw, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(rw, http.StatusOK, map[string]bool{"ok": true})
}

func (w *WebServer) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	now := time.Now().UTC()
	w.sessMu.Lock()
	defer w.sessMu.Unlock()
	exp, ok := w.sessions[c.Value]
	if !ok || !exp.After(now) {
		delete(w.sessions, c.Value)
		return false
	}
	return true
}

type badPortView struct {
	Port      uint16    `json:"port"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (w *WebServer) handleStatus(rw http.ResponseWriter, _ *http.Request) {
	st := w.store.Snapshot()
	now := time.Now().UTC()

	var (
		livePort  uint16
		pubKey    string
		online    int
		totalRx   uint64
		totalTx   uint64
		tunnelErr string
	)
	if w.hooks.GetTunnelError != nil {
		tunnelErr = w.hooks.GetTunnelError()
	}
	if w.tunnel != nil {
		dev, err := w.tunnel.Status()
		if err != nil {
			if tunnelErr == "" {
				tunnelErr = err.Error()
			}
		} else {
			livePort = dev.ListenPort
			if !dev.PublicKey.IsZero() {
				pubKey = dev.PublicKey.Base64()
			}
			for _, ps := range dev.Peers {
				totalRx += ps.RxBytes
				totalTx += ps.TxBytes
				if ps.HasHandshake && now.Sub(ps.LastHandshake) <= onlineWindow {
					online++
				}
			}
		}
	}
	if pubKey == "" {
		pubKey = st.ServerPublicKey
	}

	enabledCount := 0
	for _, p := range st.Peers {
		if p.Enabled {
			enabledCount++
		}
	}

	badList := make([]badPortView, 0, len(st.BadPorts))
	nowUnix := now.Unix()
	for p, exp := range st.BadPorts {
		if exp > nowUnix {
			badList = append(badList, badPortView{
				Port:      p,
				ExpiresAt: time.Unix(exp, 0).UTC(),
			})
		}
	}
	sort.Slice(badList, func(i, j int) bool { return badList[i].Port < badList[j].Port })

	rvListen := st.RendezvousListenAddr
	if w.hooks.EffectiveRVAddr != nil {
		if actual := w.hooks.EffectiveRVAddr(); actual != "" {
			rvListen = actual
		}
	}

	noTunnel := false
	if w.hooks.IsNoTunnel != nil {
		noTunnel = w.hooks.IsNoTunnel()
	}

	serverMode := "direct"
	if w.hooks.GetServerMode != nil {
		serverMode = w.hooks.GetServerMode()
	} else if st.Upstream.Enabled && st.Upstream.Profile != nil {
		serverMode = "chained"
	}

	var upstreamSnap UpstreamStatusSnapshot
	if w.hooks.GetUpstreamStatus != nil {
		upstreamSnap = w.hooks.GetUpstreamStatus()
	} else {
		upstreamSnap = BuildStaticUpstreamStatus(st.Upstream, noTunnel)
	}

	var transportSnap TransportStatusSnapshot
	if w.hooks.GetTransportStatus != nil {
		transportSnap = w.hooks.GetTransportStatus()
	} else {
		transportSnap = TransportStatusSnapshot{
			ObfsEnabled:      st.ObfsEnabled,
			AllowLegacyRaw:   st.AllowLegacyRaw,
			TLSBridgeEnabled: st.TLSBridgeEnabled,
			ObfsJunk:         st.ObfsJunk,
			ObfsPad:          st.ObfsPad,
		}
	}

	writeJSON(rw, http.StatusOK, map[string]any{
		"interfaceName":        st.InterfaceName,
		"subnet":               st.Subnet,
		"mtu":                  st.MTU,
		"publicEndpoint":       st.PublicEndpoint,
		"configuredPort":       st.CurrentPort,
		"livePort":             livePort,
		"portPoolStart":        st.PortPoolStart,
		"portPoolEnd":          st.PortPoolEnd,
		"serverPublicKey":      pubKey,
		"epoch":                st.Epoch,
		"lastRotationUnix":     st.LastRotationUnix,
		"rendezvousListenAddr": rvListen,
		"rendezvousPublicUrl":  st.RendezvousPublicURL,
		"rendezvousSni":        st.RendezvousSNI,
		"httpChallengeAddr":    st.HTTPChallengeAddr,
		"webListenAddr":        st.WebListenAddr,
		"defaultRouteMode":     st.DefaultRouteMode,
		"defaultTransportMode": st.DefaultTransportMode,
		"dns":                  st.DNS,
		"peerTotal":            len(st.Peers),
		"peerEnabled":          enabledCount,
		"peerOnline":           online,
		"totalRxBytes":         totalRx,
		"totalTxBytes":         totalTx,
		"badPorts":             badList,
		"blockedPorts":         st.BlockedPorts,
		"tls":                  w.tlsMgr.Info(),
		"activePins":           w.tlsMgr.ActivePins(),
		"netNat":               w.netNat.Status(st.NetNatName, st.Subnet),
		"serverMode":           serverMode,
		"upstream":             upstreamSnap,
		"transport":            transportSnap,
		"noTunnel":             noTunnel,
		"tunnelError":          tunnelErr,
	})
}

type peerView struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	PublicKey     string     `json:"publicKey"`
	HasPrivateKey bool       `json:"hasPrivateKey"`
	HasPreshared  bool       `json:"hasPresharedKey"`
	KeyHidden     bool       `json:"keyHidden"`
	Address       string     `json:"address"`
	Enabled       bool       `json:"enabled"`
	CreatedAt     time.Time  `json:"createdAt"`
	Online        bool       `json:"online"`
	LastHandshake *time.Time `json:"lastHandshake,omitempty"`
	RxBytes       uint64     `json:"rxBytes"`
	TxBytes       uint64     `json:"txBytes"`
	Endpoint      string     `json:"endpoint,omitempty"`
	Transport     string     `json:"transport,omitempty"`
}

func (w *WebServer) buildPeerViews(st ServerState) []peerView {
	liveByKey := make(map[string]wgnt.PeerStatus)
	var curBackend TunnelBackend
	if sw, ok := w.tunnel.(*SwitchableTunnelBackend); ok && sw != nil {
		curBackend = sw.Current()
	} else {
		curBackend = w.tunnel
	}
	if w.tunnel != nil {
		// Read raw inner status when wrapped by RelayTunnelBackend so loopback local ports identify obfs vs raw vs tls443 accurately.
		var dev wgnt.DeviceStatus
		var err error
		if rb, ok := curBackend.(*RelayTunnelBackend); ok && rb != nil {
			dev, err = rb.Inner().Status()
		} else {
			dev, err = w.tunnel.Status()
		}
		if err == nil {
			for _, ps := range dev.Peers {
				liveByKey[ps.PublicKey.Base64()] = ps
			}
		}
	}

	now := time.Now().UTC()
	out := make([]peerView, 0, len(st.Peers))
	for _, p := range st.Peers {
		v := peerView{
			ID:            p.ID,
			Name:          p.Name,
			PublicKey:     p.PublicKey,
			HasPrivateKey: !p.KeyHidden && strings.TrimSpace(p.PrivateKey) != "",
			HasPreshared:  strings.TrimSpace(p.PresharedKey) != "",
			KeyHidden:     p.KeyHidden,
			Address:       p.Address,
			Enabled:       p.Enabled,
			CreatedAt:     p.CreatedAt,
		}
		if ps, ok := liveByKey[p.PublicKey]; ok {
			v.RxBytes = ps.RxBytes
			v.TxBytes = ps.TxBytes
			if ps.HasEndpoint && ps.Endpoint.IsValid() {
				epStr, tr := resolvePeerTransport(curBackend, w.hooks.LookupTLSBridgeSession, ps.Endpoint)
				v.Endpoint = epStr
				v.Transport = tr
			}
			if ps.HasHandshake {
				t := ps.LastHandshake
				v.LastHandshake = &t
				v.Online = p.Enabled && now.Sub(t) <= onlineWindow
			}
		}
		out = append(out, v)
	}
	return out
}

func (w *WebServer) handleListPeers(rw http.ResponseWriter, _ *http.Request) {
	st := w.store.Snapshot()
	writeJSON(rw, http.StatusOK, map[string]any{"peers": w.buildPeerViews(st)})
}

func (w *WebServer) handleCreatePeer(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		UsePSK *bool  `json:"usePsk"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	usePSK := true
	if req.UsePSK != nil {
		usePSK = *req.UsePSK
	}

	peer, err := w.store.AddPeer(req.Name, usePSK)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	if err := w.syncTunnelPeers(); err != nil {
		_, _ = w.store.DeletePeer(peer.ID)
		writeError(rw, http.StatusInternalServerError, fmt.Sprintf("apply peer to tunnel failed: %v", err))
		return
	}

	if w.logs != nil {
		w.logs.Info("peers", "added device %s (%s)", peer.Name, peer.Address)
	}

	resp := map[string]any{
		"peer": toSinglePeerView(peer),
	}
	if bundle, pErr := w.buildPairingBundle(peer.ID, PairingOptions{}); pErr == nil {
		resp["pairing"] = bundle
	} else {
		resp["pairingError"] = pErr.Error()
	}
	writeJSON(rw, http.StatusCreated, resp)
}

func (w *WebServer) handleTogglePeer(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if r.Body != nil {
		if err := decodeOptionalJSONBody(rw, r, &req); err != nil {
			writeError(rw, http.StatusBadRequest, err.Error())
			return
		}
	}

	st := w.store.Snapshot()
	idx := findPeerIndexByID(st.Peers, id)
	if idx < 0 {
		writeError(rw, http.StatusNotFound, "device not found")
		return
	}
	target := !st.Peers[idx].Enabled
	if req.Enabled != nil {
		target = *req.Enabled
	}

	prev := st.Peers[idx].Enabled
	peer, err := w.store.SetPeerEnabled(id, target)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if err := w.syncTunnelPeers(); err != nil {
		_, _ = w.store.SetPeerEnabled(id, prev)
		writeError(rw, http.StatusInternalServerError, fmt.Sprintf("sync tunnel failed: %v", err))
		return
	}
	if w.logs != nil {
		w.logs.Info("peers", "set device %s enabled=%v", peer.Name, peer.Enabled)
	}
	writeJSON(rw, http.StatusOK, map[string]any{"peer": toSinglePeerView(peer)})
}

func (w *WebServer) handleDeletePeer(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removed, err := w.store.DeletePeer(id)
	if err != nil {
		writeError(rw, http.StatusNotFound, err.Error())
		return
	}
	if err := w.syncTunnelPeers(); err != nil && w.logs != nil {
		w.logs.Warn("peers", "deleted %s but failed to sync tunnel: %v", removed.Name, err)
	}
	if w.logs != nil {
		w.logs.Info("peers", "deleted device %s (%s)", removed.Name, removed.Address)
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "id": removed.ID})
}

func (w *WebServer) handlePeerPairing(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		IncludePins      *bool           `json:"includePins"`
		RouteMode        proto.RouteMode `json:"routeMode"`
		EndpointOverride string          `json:"endpointOverride"`
	}
	if err := decodeOptionalJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	bundle, err := w.buildPairingBundle(id, PairingOptions{
		IncludePins:      req.IncludePins,
		RouteMode:        req.RouteMode,
		EndpointOverride: req.EndpointOverride,
	})
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, http.StatusOK, bundle)
}

func (w *WebServer) handleHidePeerKey(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer, err := w.store.HidePeerPrivateKey(id)
	if err != nil {
		writeError(rw, http.StatusNotFound, err.Error())
		return
	}
	if w.logs != nil {
		w.logs.Info("peers", "erased stored private key for device %s after pairing", peer.Name)
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "id": peer.ID, "keyHidden": true})
}

func (w *WebServer) handleRotatePeerKeys(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	peer, err := w.store.RotatePeerKeys(id)
	if err != nil {
		writeError(rw, http.StatusNotFound, err.Error())
		return
	}
	if err := w.syncTunnelPeers(); err != nil {
		writeError(rw, http.StatusInternalServerError, fmt.Sprintf("apply rotated peer key to tunnel failed: %v", err))
		return
	}
	if w.logs != nil {
		w.logs.Info("peers", "rotated WireGuard keys for device %s", peer.Name)
	}

	resp := map[string]any{
		"peer": toSinglePeerView(peer),
	}
	if bundle, pErr := w.buildPairingBundle(peer.ID, PairingOptions{}); pErr == nil {
		resp["pairing"] = bundle
	} else {
		resp["pairingError"] = pErr.Error()
	}
	writeJSON(rw, http.StatusOK, resp)
}

func (w *WebServer) buildPairingBundle(peerID string, opts PairingOptions) (map[string]any, error) {
	payload, err := w.store.BuildPairingPayload(peerID, w.tlsMgr.ActivePins(), opts)
	if err != nil {
		return nil, err
	}
	uri, err := proto.EncodePairing(payload)
	if err != nil {
		return nil, err
	}
	pngBytes, err := qrcode.Encode(uri, qrcode.Medium, 280)
	if err != nil {
		return nil, fmt.Errorf("encode pairing QR code: %w", err)
	}
	qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
	return map[string]any{
		"uri":       uri,
		"qrDataUrl": qrDataURL,
		"payload":   payload,
	}, nil
}

func toSinglePeerView(p PeerRecord) peerView {
	return peerView{
		ID:            p.ID,
		Name:          p.Name,
		PublicKey:     p.PublicKey,
		HasPrivateKey: !p.KeyHidden && strings.TrimSpace(p.PrivateKey) != "",
		HasPreshared:  strings.TrimSpace(p.PresharedKey) != "",
		KeyHidden:     p.KeyHidden,
		Address:       p.Address,
		Enabled:       p.Enabled,
		CreatedAt:     p.CreatedAt,
	}
}

func (w *WebServer) syncTunnelPeers() error {
	if w.tunnel == nil {
		return nil
	}
	cfg, err := w.store.BuildDeviceConfig()
	if err != nil {
		return err
	}
	return w.tunnel.ApplyConfig(cfg)
}

func (w *WebServer) handleGetTLS(rw http.ResponseWriter, _ *http.Request) {
	st := w.store.Snapshot()
	writeJSON(rw, http.StatusOK, map[string]any{
		"info":       w.tlsMgr.Info(),
		"activePins": w.tlsMgr.ActivePins(),
		"config":     st.TLS,
	})
}

func (w *WebServer) handleTLSSelfSigned(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := decodeOptionalJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	st := w.store.Snapshot()
	hosts := compactStringSlice(req.Hosts)
	if len(hosts) == 0 {
		hosts = compactStringSlice([]string{st.PublicEndpoint, st.TLS.ACMEDomain, "127.0.0.1", "localhost"})
	}

	info, err := w.tlsMgr.SwitchToSelfSigned(hosts)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := w.store.Update(func(cur *ServerState) error {
		cur.TLS.Mode = tlsmanager.ModeSelfSigned
		cur.TLS.SelfSignedHosts = append([]string(nil), hosts...)
		return nil
	}); err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	if w.logs != nil {
		w.logs.Info("tls", "hot-switched to self-signed certificate (pin=%s, hosts=%v)", info.SPKIPin, hosts)
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"info":       info,
		"activePins": w.tlsMgr.ActivePins(),
	})
}

func (w *WebServer) handleTLSImportPEM(rw http.ResponseWriter, r *http.Request) {
	var certPEM, keyPEM []byte

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("parse multipart form: %v", err))
			return
		}
		var err error
		certPEM, err = readFormFileOrValue(r, "cert")
		if err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("cert: %v", err))
			return
		}
		keyPEM, err = readFormFileOrValue(r, "key")
		if err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("key: %v", err))
			return
		}
	} else {
		var req struct {
			CertPEM string `json:"certPem"`
			KeyPEM  string `json:"keyPem"`
		}
		if err := decodeJSONBody(rw, r, &req); err != nil {
			writeError(rw, http.StatusBadRequest, err.Error())
			return
		}
		certPEM = []byte(req.CertPEM)
		keyPEM = []byte(req.KeyPEM)
	}

	info, err := w.tlsMgr.ImportPEM(certPEM, keyPEM)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := w.store.Update(func(cur *ServerState) error {
		cur.TLS.Mode = tlsmanager.ModeImported
		return nil
	}); err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	if w.logs != nil {
		w.logs.Info("tls", "hot-switched to imported PEM certificate (subject=%q, pin=%s)", info.Subject, info.SPKIPin)
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"info":       info,
		"activePins": w.tlsMgr.ActivePins(),
	})
}

func (w *WebServer) handleTLSImportPFX(rw http.ResponseWriter, r *http.Request) {
	var (
		pfxBytes []byte
		password string
	)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("parse multipart form: %v", err))
			return
		}
		var err error
		pfxBytes, err = readFormFileOrValue(r, "pfx")
		if err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("pfx: %v", err))
			return
		}
		password = r.FormValue("password")
	} else {
		var req struct {
			PFXBase64 string `json:"pfxBase64"`
			Password  string `json:"password"`
		}
		if err := decodeJSONBody(rw, r, &req); err != nil {
			writeError(rw, http.StatusBadRequest, err.Error())
			return
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.PFXBase64))
		if err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("decode pfxBase64: %v", err))
			return
		}
		pfxBytes = raw
		password = req.Password
	}

	info, err := w.tlsMgr.ImportPFX(pfxBytes, password)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := w.store.Update(func(cur *ServerState) error {
		cur.TLS.Mode = tlsmanager.ModeImported
		return nil
	}); err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	if w.logs != nil {
		w.logs.Info("tls", "hot-switched to imported PFX certificate (subject=%q, pin=%s)", info.Subject, info.SPKIPin)
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"info":       info,
		"activePins": w.tlsMgr.ActivePins(),
	})
}

func (w *WebServer) handleTLSACME(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain            string `json:"domain"`
		Email             string `json:"email"`
		HTTPChallengeAddr string `json:"httpChallengeAddr"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	httpAddr := strings.TrimSpace(req.HTTPChallengeAddr)
	if httpAddr != "" {
		if err := validateListenAddr(httpAddr); err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("httpChallengeAddr: %v", err))
			return
		}
	}

	prev := w.store.Snapshot()
	info, err := w.tlsMgr.SwitchToACME(req.Domain, req.Email)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := w.store.Update(func(cur *ServerState) error {
		cur.TLS.Mode = tlsmanager.ModeACME
		cur.TLS.ACMEDomain = info.ACMEDomain
		cur.TLS.ACMEEmail = strings.TrimSpace(req.Email)
		if req.HTTPChallengeAddr != "" {
			cur.HTTPChallengeAddr = httpAddr
		}
		return nil
	})
	if err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}

	if updated.HTTPChallengeAddr != prev.HTTPChallengeAddr && w.hooks.OnRendezvousRebind != nil {
		if rebindErr := w.hooks.OnRendezvousRebind(updated.RendezvousListenAddr, updated.HTTPChallengeAddr); rebindErr != nil && w.logs != nil {
			w.logs.Warn("tls", "failed to bind HTTP-01 challenge listener %q: %v", updated.HTTPChallengeAddr, rebindErr)
		}
	}
	if w.logs != nil {
		w.logs.Info("tls", "hot-switched to ACME mode for domain %s", info.ACMEDomain)
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"info":       info,
		"activePins": w.tlsMgr.ActivePins(),
	})
}

func (w *WebServer) handleGetSettings(rw http.ResponseWriter, _ *http.Request) {
	st := w.store.Snapshot()
	writeJSON(rw, http.StatusOK, map[string]any{
		"publicEndpoint":       st.PublicEndpoint,
		"rendezvousListenAddr": st.RendezvousListenAddr,
		"rendezvousPublicUrl":  st.RendezvousPublicURL,
		"rendezvousSni":        st.RendezvousSNI,
		"httpChallengeAddr":    st.HTTPChallengeAddr,
		"webListenAddr":        st.WebListenAddr,
		"portPoolStart":        st.PortPoolStart,
		"portPoolEnd":          st.PortPoolEnd,
		"blockedPorts":         st.BlockedPorts,
		"badPortTtlSec":        st.BadPortTTLSec,
		"rotationCooldownSec":  st.RotationCooldownSec,
		"perPeerCooldownSec":   st.PerPeerCooldownSec,
		"activeGateEnabled":    st.ActiveGateEnabled,
		"activeGateSec":        st.ActiveGateSec,
		"dns":                  st.DNS,
		"defaultRouteMode":     st.DefaultRouteMode,
		"defaultTransportMode": st.DefaultTransportMode,
		"obfsEnabled":          st.ObfsEnabled,
		"obfsKey":              st.ObfsKey,
		"obfsJunk":             st.ObfsJunk,
		"obfsPad":              st.ObfsPad,
		"allowLegacyRaw":       st.AllowLegacyRaw,
		"tlsBridgeEnabled":     st.TLSBridgeEnabled,
		"pageTemplate":         st.PageTemplate,
	})
}

func (w *WebServer) handleSaveSettings(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicEndpoint       string              `json:"publicEndpoint"`
		RendezvousListenAddr string              `json:"rendezvousListenAddr"`
		RendezvousPublicURL  string              `json:"rendezvousPublicUrl"`
		RendezvousSNI        string              `json:"rendezvousSni"`
		HTTPChallengeAddr    string              `json:"httpChallengeAddr"`
		PortPoolStart        uint16              `json:"portPoolStart"`
		PortPoolEnd          uint16              `json:"portPoolEnd"`
		BlockedPorts         []uint16            `json:"blockedPorts"`
		BadPortTTLSec        int64               `json:"badPortTtlSec"`
		RotationCooldownSec  int64               `json:"rotationCooldownSec"`
		PerPeerCooldownSec   int64               `json:"perPeerCooldownSec"`
		ActiveGateEnabled    bool                `json:"activeGateEnabled"`
		ActiveGateSec        int64               `json:"activeGateSec"`
		DNS                  []string            `json:"dns"`
		DefaultRouteMode     proto.RouteMode     `json:"defaultRouteMode"`
		DefaultTransportMode proto.TransportMode `json:"defaultTransportMode"`
		ObfsEnabled          *bool               `json:"obfsEnabled"`
		ObfsJunk             *int                `json:"obfsJunk"`
		ObfsPad              *int                `json:"obfsPad"`
		AllowLegacyRaw       *bool               `json:"allowLegacyRaw"`
		TLSBridgeEnabled     *bool               `json:"tlsBridgeEnabled"`
		RegenerateObfsKey    bool                `json:"regenerateObfsKey"`
		PageTemplate         string              `json:"pageTemplate"`
		NewAdminToken        string              `json:"newAdminToken"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	req.PublicEndpoint = strings.TrimSpace(req.PublicEndpoint)
	req.RendezvousListenAddr = strings.TrimSpace(req.RendezvousListenAddr)
	req.RendezvousPublicURL = strings.TrimSpace(req.RendezvousPublicURL)
	req.RendezvousSNI = strings.TrimSpace(req.RendezvousSNI)
	req.HTTPChallengeAddr = strings.TrimSpace(req.HTTPChallengeAddr)
	req.NewAdminToken = strings.TrimSpace(req.NewAdminToken)

	if err := validateListenAddr(req.RendezvousListenAddr); err != nil {
		writeError(rw, http.StatusBadRequest, fmt.Sprintf("rendezvousListenAddr: %v", err))
		return
	}
	if req.HTTPChallengeAddr != "" {
		if err := validateListenAddr(req.HTTPChallengeAddr); err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("httpChallengeAddr: %v", err))
			return
		}
	}
	if req.RendezvousPublicURL != "" {
		u, err := url.Parse(req.RendezvousPublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeError(rw, http.StatusBadRequest, "rendezvousPublicUrl must be an absolute http(s) URL")
			return
		}
	}
	if req.PortPoolStart == 0 || req.PortPoolStart > req.PortPoolEnd {
		writeError(rw, http.StatusBadRequest, "portPoolStart must be >= 1 and <= portPoolEnd")
		return
	}
	if req.BadPortTTLSec < 60 {
		writeError(rw, http.StatusBadRequest, "badPortTtlSec must be >= 60")
		return
	}
	if req.RotationCooldownSec < 0 || req.PerPeerCooldownSec < 0 {
		writeError(rw, http.StatusBadRequest, "cooldown values must be >= 0")
		return
	}
	if req.ActiveGateSec < 1 {
		writeError(rw, http.StatusBadRequest, "activeGateSec must be >= 1")
		return
	}
	if req.DefaultRouteMode == "" {
		req.DefaultRouteMode = proto.RouteModeExcludeLAN
	} else if !req.DefaultRouteMode.Valid() {
		writeError(rw, http.StatusBadRequest, fmt.Sprintf("invalid defaultRouteMode %q", req.DefaultRouteMode))
		return
	}
	if req.DefaultTransportMode != "" && !req.DefaultTransportMode.Valid() {
		writeError(rw, http.StatusBadRequest, fmt.Sprintf("invalid defaultTransportMode %q", req.DefaultTransportMode))
		return
	}
	if req.ObfsJunk != nil && (*req.ObfsJunk < 0 || *req.ObfsJunk > 16) {
		writeError(rw, http.StatusBadRequest, "obfsJunk must be between 0 and 16")
		return
	}
	if req.ObfsPad != nil && (*req.ObfsPad < 0 || *req.ObfsPad > 256) {
		writeError(rw, http.StatusBadRequest, "obfsPad must be between 0 and 256")
		return
	}
	cleanDNS := make([]string, 0, len(req.DNS))
	for _, raw := range req.DNS {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("invalid DNS IP %q: %v", s, err))
			return
		}
		cleanDNS = append(cleanDNS, addr.String())
	}
	if req.NewAdminToken != "" && len(req.NewAdminToken) < 8 {
		writeError(rw, http.StatusBadRequest, "newAdminToken must be at least 8 characters")
		return
	}

	cleanBlocked := make([]uint16, 0, len(req.BlockedPorts))
	seenBlocked := make(map[uint16]bool, len(req.BlockedPorts))
	for _, p := range req.BlockedPorts {
		if p > 0 && !seenBlocked[p] {
			seenBlocked[p] = true
			cleanBlocked = append(cleanBlocked, p)
		}
	}

	prev := w.store.Snapshot()
	var freshObfsKey string
	if req.RegenerateObfsKey {
		k, kErr := randomBase64(32)
		if kErr != nil {
			writeError(rw, http.StatusInternalServerError, kErr.Error())
			return
		}
		freshObfsKey = k
	}
	updated, err := w.store.Update(func(cur *ServerState) error {
		cur.PublicEndpoint = req.PublicEndpoint
		cur.RendezvousListenAddr = req.RendezvousListenAddr
		cur.RendezvousPublicURL = req.RendezvousPublicURL
		cur.RendezvousSNI = req.RendezvousSNI
		cur.HTTPChallengeAddr = req.HTTPChallengeAddr
		cur.PortPoolStart = req.PortPoolStart
		cur.PortPoolEnd = req.PortPoolEnd
		cur.BlockedPorts = cleanBlocked
		cur.BadPortTTLSec = req.BadPortTTLSec
		cur.RotationCooldownSec = req.RotationCooldownSec
		cur.PerPeerCooldownSec = req.PerPeerCooldownSec
		cur.ActiveGateEnabled = req.ActiveGateEnabled
		cur.ActiveGateSec = req.ActiveGateSec
		cur.DNS = cleanDNS
		cur.DefaultRouteMode = req.DefaultRouteMode
		if req.DefaultTransportMode != "" {
			cur.DefaultTransportMode = req.DefaultTransportMode
		}
		if req.ObfsEnabled != nil {
			cur.ObfsEnabled = *req.ObfsEnabled
		}
		if req.ObfsJunk != nil {
			cur.ObfsJunk = *req.ObfsJunk
		}
		if req.ObfsPad != nil {
			cur.ObfsPad = *req.ObfsPad
		}
		if req.AllowLegacyRaw != nil {
			cur.AllowLegacyRaw = *req.AllowLegacyRaw
		}
		if req.TLSBridgeEnabled != nil {
			cur.TLSBridgeEnabled = *req.TLSBridgeEnabled
		}
		if freshObfsKey != "" {
			cur.ObfsKey = freshObfsKey
		}
		cur.PageTemplate = req.PageTemplate
		if req.NewAdminToken != "" {
			cur.AdminToken = req.NewAdminToken
		}
		return nil
	})
	if err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}

	obfsChanged := updated.ObfsEnabled != prev.ObfsEnabled ||
		updated.ObfsKey != prev.ObfsKey ||
		updated.ObfsJunk != prev.ObfsJunk ||
		updated.ObfsPad != prev.ObfsPad ||
		updated.AllowLegacyRaw != prev.AllowLegacyRaw
	if obfsChanged && w.hooks.OnObfsPolicyChanged != nil {
		if obErr := w.hooks.OnObfsPolicyChanged(); obErr != nil {
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("apply obfuscation policy failed: %v", obErr))
			return
		}
	}

	needRebind := updated.RendezvousListenAddr != prev.RendezvousListenAddr || updated.HTTPChallengeAddr != prev.HTTPChallengeAddr
	if needRebind && w.hooks.OnRendezvousRebind != nil {
		if rebindErr := w.hooks.OnRendezvousRebind(updated.RendezvousListenAddr, updated.HTTPChallengeAddr); rebindErr != nil {
			// Roll back listener addresses on rebind failure so live serving stays healthy.
			_, _ = w.store.Update(func(cur *ServerState) error {
				cur.RendezvousListenAddr = prev.RendezvousListenAddr
				cur.HTTPChallengeAddr = prev.HTTPChallengeAddr
				return nil
			})
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("rebind listener failed: %v", rebindErr))
			return
		}
	}
	if w.hooks.OnFirewallSync != nil {
		w.hooks.OnFirewallSync(updated.PortPoolStart, updated.PortPoolEnd, updated.RendezvousListenAddr)
	}
	if w.logs != nil {
		w.logs.Info("settings", "updated server settings (endpoint=%q, pool=%d-%d, rv=%s)",
			updated.PublicEndpoint, updated.PortPoolStart, updated.PortPoolEnd, updated.RendezvousListenAddr)
	}
	writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *WebServer) handleForceRotate(rw http.ResponseWriter, _ *http.Request) {
	oldPort, newPort, epoch, err := w.rv.ForceRotate("manual-web-ui")
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"oldPort": oldPort,
		"newPort": newPort,
		"epoch":   epoch,
	})
}

func (w *WebServer) handleEnsureNetNat(rw http.ResponseWriter, _ *http.Request) {
	st := w.store.Snapshot()
	res := w.netNat.Ensure(st.NetNatName, st.Subnet)
	writeJSON(rw, http.StatusOK, res)
}

func (w *WebServer) handleGetLogs(rw http.ResponseWriter, r *http.Request) {
	limit := 200
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if parsed, err := strconv.Atoi(q); err == nil && parsed > 0 && parsed <= 2000 {
			limit = parsed
		}
	}
	writeJSON(rw, http.StatusOK, map[string]any{
		"entries": w.logs.Entries(limit),
	})
}

func (w *WebServer) currentUpstreamSnapshot() UpstreamStatusSnapshot {
	if w.hooks.GetUpstreamStatus != nil {
		return w.hooks.GetUpstreamStatus()
	}
	noTunnel := w.hooks.IsNoTunnel != nil && w.hooks.IsNoTunnel()
	return BuildStaticUpstreamStatus(w.store.Snapshot().Upstream, noTunnel)
}

func (w *WebServer) handleGetUpstream(rw http.ResponseWriter, _ *http.Request) {
	writeJSON(rw, http.StatusOK, w.currentUpstreamSnapshot())
}

func (w *WebServer) handleImportUpstream(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		URI             string `json:"uri"`
		Enable          *bool  `json:"enable"`
		MTU             uint32 `json:"mtu"`
		AllowPeerToPeer *bool  `json:"allowPeerToPeer"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	enable := true
	if req.Enable != nil {
		enable = *req.Enable
	}

	prev := w.store.Snapshot().Upstream
	updated, err := w.store.ImportUpstreamURI(req.URI, enable, req.MTU, req.AllowPeerToPeer)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	if w.hooks.OnUpstreamReconfigure != nil && (updated.Enabled || prev.Enabled) {
		if recErr := w.hooks.OnUpstreamReconfigure(); recErr != nil {
			_, _ = w.store.Update(func(cur *ServerState) error {
				cur.Upstream = prev.Clone()
				return nil
			})
			_ = w.hooks.OnUpstreamReconfigure()
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("apply upstream chained mode failed: %v", recErr))
			return
		}
	}

	if w.logs != nil {
		w.logs.Info("upstream", "imported Hop 2 profile %q (%s:%d, enabled=%v, mtu=%d)",
			updated.Profile.Name, updated.Profile.Endpoint, updated.Profile.Port, updated.Enabled, updated.MTU)
	}
	writeJSON(rw, http.StatusOK, w.currentUpstreamSnapshot())
}

func (w *WebServer) handleToggleUpstream(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeOptionalJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	prev := w.store.Snapshot().Upstream
	target := !prev.Enabled
	if req.Enabled != nil {
		target = *req.Enabled
	}

	updated, err := w.store.SetUpstreamEnabled(target)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	if updated.Enabled != prev.Enabled && w.hooks.OnUpstreamReconfigure != nil {
		if recErr := w.hooks.OnUpstreamReconfigure(); recErr != nil {
			_, _ = w.store.Update(func(cur *ServerState) error {
				cur.Upstream = prev.Clone()
				return nil
			})
			_ = w.hooks.OnUpstreamReconfigure()
			writeError(rw, http.StatusBadRequest, fmt.Sprintf("switch server tunnel mode failed: %v", recErr))
			return
		}
	}

	if w.logs != nil {
		w.logs.Info("upstream", "switched server mode to %s", map[bool]string{true: "chained (二跳级联)", false: "direct (直连落地)"}[updated.Enabled])
	}
	writeJSON(rw, http.StatusOK, w.currentUpstreamSnapshot())
}

func (w *WebServer) handleUpstreamSettings(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		MTU             uint32 `json:"mtu"`
		AllowPeerToPeer bool   `json:"allowPeerToPeer"`
	}
	if err := decodeJSONBody(rw, r, &req); err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := w.store.UpdateUpstreamSettings(req.MTU, req.AllowPeerToPeer)
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if w.hooks.OnUpstreamSettingsUpdated != nil {
		if err := w.hooks.OnUpstreamSettingsUpdated(updated.MTU, updated.AllowPeerToPeer); err != nil {
			writeError(rw, http.StatusBadRequest, err.Error())
			return
		}
	}
	if w.logs != nil {
		w.logs.Info("upstream", "updated chained router settings (mtu=%d, allowPeerToPeer=%v)", updated.MTU, updated.AllowPeerToPeer)
	}
	writeJSON(rw, http.StatusOK, w.currentUpstreamSnapshot())
}

func (w *WebServer) handleSyncUpstream(rw http.ResponseWriter, r *http.Request) {
	if w.hooks.OnUpstreamSync == nil {
		writeError(rw, http.StatusBadRequest, "upstream sync is unavailable")
		return
	}
	res, err := w.hooks.OnUpstreamSync(r.Context())
	if err != nil {
		writeError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(rw, http.StatusOK, res)
}

func (w *WebServer) handleClearUpstream(rw http.ResponseWriter, _ *http.Request) {
	prev := w.store.Snapshot().Upstream
	if err := w.store.ClearUpstream(); err != nil {
		writeError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	if prev.Enabled && w.hooks.OnUpstreamReconfigure != nil {
		if recErr := w.hooks.OnUpstreamReconfigure(); recErr != nil {
			writeError(rw, http.StatusInternalServerError, fmt.Sprintf("restore direct tunnel failed: %v", recErr))
			return
		}
	}
	if w.logs != nil {
		w.logs.Info("upstream", "cleared Hop 2 upstream configuration and restored direct mode")
	}
	writeJSON(rw, http.StatusOK, w.currentUpstreamSnapshot())
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func decodeJSONBody(rw http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(rw, r.Body, maxUploadBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func decodeOptionalJSONBody(rw http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(rw, r.Body, maxUploadBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func readFormFileOrValue(r *http.Request, field string) ([]byte, error) {
	f, _, err := r.FormFile(field)
	if err == nil {
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, maxUploadBytes))
	}
	val := r.FormValue(field)
	if strings.TrimSpace(val) != "" {
		return []byte(val), nil
	}
	return nil, errors.New("file or field is required")
}

func validateListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("expected host:port (or :port): %w", err)
	}
	_ = host
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", portStr)
	}
	return nil
}

func compactStringSlice(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func writeJSON(rw http.ResponseWriter, status int, payload any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(payload)
}

func writeError(rw http.ResponseWriter, status int, msg string) {
	writeJSON(rw, status, map[string]string{"error": msg})
}
