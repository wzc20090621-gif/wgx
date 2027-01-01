package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wgx/pkg/obfs"
	"wgx/pkg/proto"
	"wgx/pkg/route"
	"wgx/pkg/tlsbridge"
)

// ConnectionState represents the current lifecycle stage of wgx-client's tunnel.
type ConnectionState string

const (
	StateDisconnected       ConnectionState = "disconnected"
	StatePreflight          ConnectionState = "preflight"
	StateVerifyingHandshake ConnectionState = "verifying_handshake"
	StateConnected          ConnectionState = "connected"
	StateSafeProtected      ConnectionState = "safe_protected"
)

// ControllerOptions configures Controller startup, overrides, and test hooks.
type ControllerOptions struct {
	DataDir                    string
	NoTunnel                   bool
	WebListenOverride          string
	TunnelFactory              func() ClientTunnelBackend
	RendezvousTiming           RendezvousTiming
	SafeConnectTimeoutOverride time.Duration
	Clock                      func() time.Time
}

// RoutingUpdate holds user-editable split-tunnel, transport, and proxy preferences.
type RoutingUpdate struct {
	TransportMode         proto.TransportMode `json:"transportMode,omitempty"`
	RouteMode             proto.RouteMode     `json:"routeMode"`
	CustomMode            route.CustomMode `json:"customMode"`
	CustomExcludeLAN      bool             `json:"customExcludeLan"`
	CustomCIDRs           []string         `json:"customCidrs"`
	CustomDomains         []string         `json:"customDomains"`
	SafeConnect           bool             `json:"safeConnect"`
	SafeConnectTimeoutSec int              `json:"safeConnectTimeoutSec"`
	KillSwitch            bool             `json:"killSwitch"`
	DNSProxyEnabled       bool             `json:"dnsProxyEnabled"`
	DNSProxyListenAddr    string           `json:"dnsProxyListenAddr"`
	DirectDNS             string           `json:"directDns"`
	LocalProxyEnabled     bool             `json:"localProxyEnabled"`
	LocalProxyAddr        string           `json:"localProxyAddr"`
	LocalProxyMode        string           `json:"localProxyMode"`
}

// StatusSnapshot describes the complete client status returned to the Web UI and tray.
type StatusSnapshot struct {
	ConnectionState ConnectionState       `json:"connectionState"`
	NoTunnel        bool                  `json:"noTunnel"`
	InterfaceName   string                `json:"interfaceName"`
	ProfileSummary  *ProfileSummary       `json:"profile,omitempty"`
	ActivePort      uint16                `json:"activePort"`
	ActiveEpoch     int64                 `json:"activeEpoch"`
	ConnectedAt     *time.Time            `json:"connectedAt,omitempty"`
	LastHandshake   *time.Time            `json:"lastHandshake,omitempty"`
	RxBytes         uint64                `json:"rxBytes"`
	TxBytes         uint64                `json:"txBytes"`
	RxRateBps       uint64                `json:"rxRateBps"`
	TxRateBps       uint64                `json:"txRateBps"`
	LastLookup      *LookupResult         `json:"lastLookup,omitempty"`
	LastError          string                `json:"lastError,omitempty"`
	TransportMode      proto.TransportMode   `json:"transportMode"`
	ActiveTransport    string                `json:"activeTransport,omitempty"`
	TLSBridgeConnected bool                  `json:"tlsBridgeConnected"`
	RouteMode          proto.RouteMode       `json:"routeMode"`
	CustomMode      route.CustomMode      `json:"customMode"`
	SafeConnect     bool                  `json:"safeConnect"`
	KillSwitch      bool                  `json:"killSwitch"`
	DNSProxyActive  bool                  `json:"dnsProxyActive"`
	DNSProxyAddr    string                `json:"dnsProxyAddr,omitempty"`
	LocalProxyActive bool                 `json:"localProxyActive"`
	LocalProxyAddr  string                `json:"localProxyAddr,omitempty"`
	Gateway         route.GatewaySnapshot `json:"gateway"`
	RouteCount      int                   `json:"routeCount"`
	AppliedRoutes   []string              `json:"appliedRoutes,omitempty"`
	WebListenAddr   string                `json:"webListenAddr"`
}

// ProfileSummary contains only non-secret fields from the active PairingPayload.
type ProfileSummary struct {
	Name          string          `json:"name"`
	Endpoint      string          `json:"endpoint"`
	InitialPort   uint16          `json:"initialPort"`
	ClientIP      string          `json:"clientIp"`
	DNS           []string        `json:"dns"`
	RendezvousURL string          `json:"rendezvousUrl"`
	SNI           string          `json:"sni,omitempty"`
	Pinned        bool            `json:"pinned"`
	PinCount      int             `json:"pinCount"`
	DefaultRoute  proto.RouteMode     `json:"defaultRoute"`
	DefaultTransp proto.TransportMode `json:"defaultTransport,omitempty"`
	HasPSK        bool                `json:"hasPsk"`
	HasObfs       bool                `json:"hasObfs"`
}

// DiagnosticBundle is the sanitized export bundle with all private secrets stripped.
type DiagnosticBundle struct {
	GeneratedAt   time.Time             `json:"generatedAt"`
	Status        StatusSnapshot        `json:"status"`
	RoutePreview  []string              `json:"routePreview"`
	CustomMode    route.CustomMode      `json:"customMode"`
	CustomCIDRs   []string              `json:"customCidrs"`
	CustomDomains []string              `json:"customDomains"`
	RecentLogs    []LogEntry            `json:"recentLogs"`
}

// Controller orchestrates pairing import, pre-flight lookup, two-phase Safe Connect,
// self-healing rendezvous monitoring, dynamic /32 routes, DNS proxy, and local proxy.
type Controller struct {
	opts  ControllerOptions
	store *ClientStore
	logs  *LogBuffer
	now   func() time.Time

	opMu sync.Mutex // serializes Connect / Disconnect / Import / SaveRouting / Recover

	mu              sync.RWMutex
	connState       ConnectionState
	tunnel          ClientTunnelBackend
	obfsProxy       *obfs.ClientObfsProxy
	tlsBridge       *tlsbridge.ClientBridge
	dnsProxy        *route.DNSProxy
	localProxy      *route.LocalProxy
	rvClient        *RendezvousClient
	sessionCancel   context.CancelFunc
	sessionWG       sync.WaitGroup
	attemptStart    time.Time
	connectedAt     time.Time
	clientPriv      proto.Key
	serverPub       proto.Key
	psk             proto.Key
	endpointIP      netip.Addr
	rvIP            netip.Addr
	activeTransport string
	activePort      uint16
	activeEpoch     int64
	lastLookup      *LookupResult
	lastError       string
	lastHandshake   time.Time
	hasHandshake    bool
	rxBytes         uint64
	txBytes         uint64
	rxRateBps       uint64
	txRateBps       uint64
	appliedRoutes   []string
	webAddr         string
}

// NewController initializes the persistent client store and controller state.
func NewController(opts ControllerOptions) (*Controller, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("DataDir is required")
	}
	logs := NewLogBuffer(500, true)
	cfgPath := filepath.Join(opts.DataDir, clientStateFileName)
	store, created, err := OpenClientStore(cfgPath)
	if err != nil {
		return nil, err
	}
	if created {
		logs.Info("client", "initialized new client config at %s", cfgPath)
	}
	clk := opts.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Controller{
		opts:      opts,
		store:     store,
		logs:      logs,
		now:       clk,
		connState: StateDisconnected,
	}, nil
}

// Store returns the persistent ClientStore.
func (c *Controller) Store() *ClientStore { return c.store }

// Logs returns the client audit log buffer.
func (c *Controller) Logs() *LogBuffer { return c.logs }

// Tunnel returns the active ClientTunnelBackend, or nil if disconnected.
func (c *Controller) Tunnel() ClientTunnelBackend {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tunnel
}

// SetBoundWebAddr records the actual bound HTTP URL of the embedded client console.
func (c *Controller) SetBoundWebAddr(addr string) {
	c.mu.Lock()
	c.webAddr = addr
	c.mu.Unlock()
}

// ImportURI disconnects any active session and stores a validated wgx://v1/... pairing URI.
func (c *Controller) ImportURI(uri string) (proto.PairingPayload, error) {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.disconnectLocked("re-importing pairing code")
	payload, err := c.store.ImportPairingURI(uri)
	if err != nil {
		return proto.PairingPayload{}, err
	}
	c.logs.Info("pairing", "imported device profile %q (%s -> %s:%d, pinned=%v)",
		payload.Name, payload.ClientIP, payload.Endpoint, payload.Port, len(payload.Pins) > 0)
	return payload, nil
}

// Connect runs pre-flight rendezvous lookup, brings up Phase 1, verifies Safe Connect handshake
// when enabled, and promotes to Phase 2 split-tunnel routes while launching background self-healing.
func (c *Controller) Connect(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if c.currentConnState() != StateDisconnected {
		return errors.New("tunnel session already active")
	}

	st := c.store.Snapshot()
	if st.Profile == nil {
		return errors.New("no pairing profile configured; import a wgx://v1/... string first")
	}

	epIP, rvIP, bypassIPs, err := resolveServerBypassIPs(ctx, st.Profile)
	if err != nil {
		return err
	}

	cPriv, err := proto.ParseKeyBase64(st.Profile.ClientPrivateKey)
	if err != nil {
		return err
	}
	sPub, err := proto.ParseKeyBase64(st.Profile.ServerPublicKey)
	if err != nil {
		return err
	}
	var psk proto.Key
	if strings.TrimSpace(st.Profile.PresharedKey) != "" {
		psk, err = proto.ParseKeyBase64(st.Profile.PresharedKey)
		if err != nil {
			return err
		}
	}
	clientIP, err := netip.ParsePrefix(st.Profile.ClientIP)
	if err != nil {
		return err
	}
	vpnSubnet, _, err := ComputeTunnelRoutes(st)
	if err != nil {
		return err
	}

	rvClient, err := NewRendezvousClient(*st.Profile, directIPv4DialContext(rvIP), c.opts.RendezvousTiming)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.connState = StatePreflight
	c.lastError = ""
	c.clientPriv = cPriv
	c.serverPub = sPub
	c.psk = psk
	c.endpointIP = epIP
	c.rvIP = rvIP
	c.mu.Unlock()

	// Step 1: Pre-flight read-only port lookup BEFORE touching tunnel routes.
	activePort := st.LastPort
	if activePort == 0 {
		activePort = st.Profile.Port
	}
	activeEpoch := st.LastEpoch

	res, lookupErr := rvClient.Lookup(ctx, 4*time.Second)
	c.recordLookup(res, lookupErr)
	if lookupErr == nil && res.Port > 0 {
		activePort = res.Port
		activeEpoch = res.Epoch
		_, _ = c.store.Update(func(cur *ClientState) error {
			cur.LastPort = activePort
			cur.LastEpoch = activeEpoch
			return nil
		})
		c.logs.Info("rendezvous", "pre-flight lookup aligned port %d (epoch=%d, rtt=%s)",
			activePort, activeEpoch, res.Latency.Round(time.Millisecond))
	} else {
		c.logs.Warn("rendezvous", "pre-flight lookup failed (%v); falling back to cached port %d",
			lookupErr, activePort)
	}

	// Step 2: Select transport (obfs_udp / tls443 / raw_udp) and start local proxy if needed.
	desiredTransport := selectInitialTransport(st.TransportMode, st.Profile)
	wgEndpointIP := epIP
	wgEndpointPort := activePort
	var targetMTU uint32
	var obfsPx *obfs.ClientObfsProxy
	var tlsBr *tlsbridge.ClientBridge

	if !c.opts.NoTunnel {
		switch desiredTransport {
		case "obfs_udp":
			junk := st.Profile.ObfsJunk
			if junk <= 0 {
				junk = obfs.DefaultJunkCount
			}
			pad := st.Profile.ObfsPad
			if pad <= 0 {
				pad = obfs.DefaultMaxPad
			}
			codec, cErr := obfs.NewCodecFromBase64(st.Profile.ObfsKey, junk, pad)
			if cErr != nil {
				c.logs.Warn("obfs", "invalid obfs key (%v); falling back to raw_udp", cErr)
				desiredTransport = "raw_udp"
			} else {
				px, pErr := obfs.NewClientObfsProxy(codec, netip.AddrPortFrom(epIP, activePort))
				if pErr != nil {
					c.logs.Warn("obfs", "start local obfs proxy failed (%v); falling back to raw_udp", pErr)
					desiredTransport = "raw_udp"
				} else {
					obfsPx = px
					obfsPx.SendJunkBurst()
					localAP := obfsPx.LocalAddrPort()
					wgEndpointIP = localAP.Addr()
					wgEndpointPort = localAP.Port()
					targetMTU = 1320
					c.logs.Info("obfs", "obfuscated UDP proxy active %s -> %s:%d (junk=%d, pad=%d, mtu=%d)",
						localAP, epIP, activePort, junk, pad, targetMTU)
				}
			}
		case "tls443":
			br, bErr := tlsbridge.NewClientBridge(tlsbridge.ClientConfig{
				RendezvousURL: st.Profile.RendezvousURL,
				ServerIP:      rvIP,
				SNI:           st.Profile.SNI,
				Pins:          st.Profile.Pins,
				ClientPriv:    cPriv,
				ServerPub:     sPub,
				PSK:           psk,
				Logf:          func(lvl, msg string) { c.logs.Logf(lvl, "tls443", "%s", msg) },
			})
			if bErr != nil {
				c.resetRuntimeState(StateDisconnected, bErr.Error())
				return fmt.Errorf("start :443 TLS tunnel bridge: %w", bErr)
			}
			tlsBr = br
			_ = tlsBr.WaitConnected(ctx, 4*time.Second)
			localAP := tlsBr.LocalAddrPort()
			wgEndpointIP = localAP.Addr()
			wgEndpointPort = localAP.Port()
			targetMTU = 1280
			c.logs.Info("tls443", "TLS-443 tunnel bridge active %s -> %s (connected=%v, mtu=%d)",
				localAP, rvIP, tlsBr.Connected(), targetMTU)
		}
	}

	// Start Phase 1 (VPN subnet route only — normal internet unaffected).
	tunnel := c.makeTunnelBackend()
	attemptStart := c.now()
	p1 := Phase1Params{
		InterfaceName:   st.InterfaceName,
		ClientIP:        clientIP,
		VPNSubnet:       vpnSubnet,
		EndpointIP:      wgEndpointIP,
		EndpointPort:    wgEndpointPort,
		PinnedBypassIPs: bypassIPs,
		PrivateKey:      cPriv,
		ServerPublicKey: sPub,
		PresharedKey:    psk,
		Keepalive:       25,
		MTU:             targetMTU,
	}
	if err := tunnel.StartPhase1(p1); err != nil {
		if obfsPx != nil {
			_ = obfsPx.Close()
		}
		if tlsBr != nil {
			_ = tlsBr.Close()
		}
		_ = tunnel.Close()
		c.resetRuntimeState(StateDisconnected, err.Error())
		return fmt.Errorf("start WireGuard Phase 1: %w", err)
	}

	sessionCtx, sessionCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	c.tunnel = tunnel
	c.obfsProxy = obfsPx
	c.tlsBridge = tlsBr
	c.activeTransport = desiredTransport
	c.rvClient = rvClient
	c.sessionCancel = sessionCancel
	c.attemptStart = attemptStart
	c.connectedAt = c.now()
	c.activePort = activePort
	c.activeEpoch = activeEpoch
	c.hasHandshake = false
	c.lastHandshake = time.Time{}
	c.rxBytes = 0
	c.txBytes = 0
	c.rxRateBps = 0
	c.txRateBps = 0
	c.appliedRoutes = []string{vpnSubnet.String()}
	c.mu.Unlock()

	// Step 3: Safe Connect handshake verification (when mode takes over internet routes).
	needSafe := st.SafeConnect && HijacksDefaultRoute(st)
	if !needSafe {
		if err := c.promoteToPhase2Locked(); err != nil {
			c.disconnectLocked("phase 2 route error")
			return err
		}
	} else {
		c.mu.Lock()
		c.connState = StateVerifyingHandshake
		c.mu.Unlock()

		waitTimeout := time.Duration(st.SafeConnectTimeoutSec) * time.Second
		if c.opts.SafeConnectTimeoutOverride > 0 {
			waitTimeout = c.opts.SafeConnectTimeoutOverride
		}
		if waitTimeout <= 0 {
			waitTimeout = 5 * time.Second
		}

		verified := c.waitForFreshHandshake(ctx, tunnel, attemptStart, waitTimeout)
		if ctx.Err() != nil {
			c.disconnectLocked("connect canceled")
			return ctx.Err()
		}

		if verified {
			if err := c.promoteToPhase2Locked(); err != nil {
				c.disconnectLocked("phase 2 promotion failed")
				return err
			}
			c.logs.Info("safe_connect", "handshake verified on udp:%d; Phase 2 routes applied", activePort)
		} else {
			msg := fmt.Sprintf("未在 %s 内收到握手响应；已开启 Safe Connect 保护物理网络不断网，后台将继续自动取号自愈",
				waitTimeout.Round(time.Millisecond))
			c.mu.Lock()
			c.connState = StateSafeProtected
			c.lastError = msg
			c.mu.Unlock()
			c.logs.Warn("safe_connect", "%s", msg)
		}
	}

	// Step 4: Start background rendezvous monitor and telemetry/Safe-Connect promotion loop.
	c.startSessionLoops(sessionCtx, rvClient, tunnel)
	return nil
}

// Disconnect cleanly stops proxies, background monitor, and closes the tunnel adapter.
func (c *Controller) Disconnect() {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.disconnectLocked("user requested disconnect")
}

// EmergencyRecover disconnects and flushes any residual routes/DNS/firewall policies immediately.
func (c *Controller) EmergencyRecover() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.stopSessionLoopsLocked()
	c.stopProxiesLocked()
	c.stopTransportBridgesLocked()

	c.mu.Lock()
	tunnel := c.tunnel
	c.tunnel = nil
	c.rvClient = nil
	c.mu.Unlock()

	var resetErr error
	if tunnel != nil {
		resetErr = tunnel.EmergencyResetRoutes()
	}
	c.resetRuntimeState(StateDisconnected, "")
	c.logs.Warn("recover", "executed emergency network recovery (routes/DNS/WFP reset)")
	return resetErr
}

// SaveRouting validates and persists split-tunnel/proxy settings, hot-applying if already connected.
func (c *Controller) SaveRouting(req RoutingUpdate) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if !req.RouteMode.Valid() {
		return fmt.Errorf("invalid route mode %q", req.RouteMode)
	}
	if req.TransportMode != "" && !req.TransportMode.Valid() {
		return fmt.Errorf("invalid transport mode %q", req.TransportMode)
	}
	if req.CustomMode == "" {
		req.CustomMode = route.CustomModeBypass
	} else if req.CustomMode != route.CustomModeBypass && req.CustomMode != route.CustomModeOnly {
		return fmt.Errorf("invalid custom mode %q", req.CustomMode)
	}
	if req.SafeConnectTimeoutSec <= 0 {
		req.SafeConnectTimeoutSec = defaultSafeConnectTimeoutSec
	}
	if strings.TrimSpace(req.DNSProxyListenAddr) == "" {
		req.DNSProxyListenAddr = defaultDNSProxyListenAddr
	}
	if strings.TrimSpace(req.DirectDNS) == "" {
		req.DirectDNS = defaultDirectDNSUpstream
	}
	if strings.TrimSpace(req.LocalProxyAddr) == "" {
		req.LocalProxyAddr = defaultLocalProxyAddr
	}
	proxyMode := strings.ToLower(strings.TrimSpace(req.LocalProxyMode))
	switch proxyMode {
	case "", "auto":
		proxyMode = "auto"
	case "tunnel", "direct":
	default:
		return fmt.Errorf("invalid localProxyMode %q", req.LocalProxyMode)
	}

	if _, err := route.ParseCIDRList(req.CustomCIDRs); err != nil {
		return err
	}
	if _, err := route.NewDomainMatcher(req.CustomDomains); err != nil {
		return err
	}

	updated, err := c.store.Update(func(cur *ClientState) error {
		if req.TransportMode != "" {
			cur.TransportMode = req.TransportMode
		}
		cur.RouteMode = req.RouteMode
		cur.CustomMode = req.CustomMode
		cur.CustomExcludeLAN = req.CustomExcludeLAN
		cur.CustomCIDRs = compactLines(req.CustomCIDRs)
		cur.CustomDomains = compactLines(req.CustomDomains)
		cur.SafeConnect = req.SafeConnect
		cur.SafeConnectTimeoutSec = req.SafeConnectTimeoutSec
		cur.KillSwitch = req.KillSwitch
		cur.DNSProxyEnabled = req.DNSProxyEnabled
		cur.DNSProxyListenAddr = strings.TrimSpace(req.DNSProxyListenAddr)
		cur.DirectDNS = strings.TrimSpace(req.DirectDNS)
		cur.LocalProxyEnabled = req.LocalProxyEnabled
		cur.LocalProxyAddr = strings.TrimSpace(req.LocalProxyAddr)
		cur.LocalProxyMode = proxyMode
		return nil
	})
	if err != nil {
		return err
	}

	c.logs.Info("routing", "saved routeMode=%s customMode=%s safeConnect=%v killSwitch=%v localProxy=%v",
		updated.RouteMode, updated.CustomMode, updated.SafeConnect, updated.KillSwitch, updated.LocalProxyEnabled)

	st := c.currentConnState()
	if st == StateConnected {
		if err := c.promoteToPhase2Locked(); err != nil {
			return fmt.Errorf("hot-apply routing rules failed: %w", err)
		}
	}
	return nil
}

// PreviewRoutes computes the resulting CIDR list for an arbitrary RoutingUpdate without persisting it.
func (c *Controller) PreviewRoutes(req RoutingUpdate) ([]string, error) {
	st := c.store.Snapshot()
	if st.Profile == nil {
		// Use default preview subnet if no profile imported yet.
		st.Profile = &proto.PairingPayload{ClientIP: "10.254.0.2/32"}
	}
	if req.RouteMode != "" {
		st.RouteMode = req.RouteMode
	}
	if req.CustomMode != "" {
		st.CustomMode = req.CustomMode
	}
	st.CustomExcludeLAN = req.CustomExcludeLAN
	st.CustomCIDRs = req.CustomCIDRs
	st.CustomDomains = req.CustomDomains

	_, allowed, err := ComputeTunnelRoutes(st)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(allowed))
	for _, p := range allowed {
		out = append(out, p.String())
	}
	return out, nil
}

// Status returns a snapshot of current client connection state, telemetry, gateway, and proxies.
func (c *Controller) Status() StatusSnapshot {
	st := c.store.Snapshot()

	c.mu.RLock()
	connState := c.connState
	tunnel := c.tunnel
	tlsBridge := c.tlsBridge
	activeTransport := c.activeTransport
	dnsProxy := c.dnsProxy
	localProxy := c.localProxy
	activePort := c.activePort
	activeEpoch := c.activeEpoch
	connectedAt := c.connectedAt
	hasHS := c.hasHandshake
	lastHS := c.lastHandshake
	rxBytes := c.rxBytes
	txBytes := c.txBytes
	rxRate := c.rxRateBps
	txRate := c.txRateBps
	lastErr := c.lastError
	applied := append([]string(nil), c.appliedRoutes...)
	var lastLookupCopy *LookupResult
	if c.lastLookup != nil {
		v := *c.lastLookup
		lastLookupCopy = &v
	}
	webAddr := c.webAddr
	c.mu.RUnlock()

	if activePort == 0 {
		activePort = st.LastPort
	}
	if activeEpoch == 0 {
		activeEpoch = st.LastEpoch
	}
	if webAddr == "" {
		webAddr = st.WebListenAddr
	}

	snap := StatusSnapshot{
		ConnectionState: connState,
		NoTunnel:        c.opts.NoTunnel,
		InterfaceName:   st.InterfaceName,
		ActivePort:      activePort,
		ActiveEpoch:     activeEpoch,
		RxBytes:         rxBytes,
		TxBytes:         txBytes,
		RxRateBps:       rxRate,
		TxRateBps:       txRate,
		LastLookup:         lastLookupCopy,
		LastError:          lastErr,
		TransportMode:      st.TransportMode,
		ActiveTransport:    activeTransport,
		TLSBridgeConnected: tlsBridge != nil && tlsBridge.Connected(),
		RouteMode:          st.RouteMode,
		CustomMode:      st.CustomMode,
		SafeConnect:     st.SafeConnect,
		KillSwitch:      st.KillSwitch,
		DNSProxyActive:  dnsProxy != nil && dnsProxy.Addr() != "",
		LocalProxyActive: localProxy != nil && localProxy.Addr() != "",
		RouteCount:      len(applied),
		AppliedRoutes:   applied,
		WebListenAddr:   webAddr,
	}
	if snap.DNSProxyActive {
		snap.DNSProxyAddr = dnsProxy.Addr()
	}
	if snap.LocalProxyActive {
		snap.LocalProxyAddr = localProxy.Addr()
	}
	if !connectedAt.IsZero() && connState != StateDisconnected {
		t := connectedAt
		snap.ConnectedAt = &t
	}
	if hasHS {
		t := lastHS
		snap.LastHandshake = &t
	}
	if st.Profile != nil {
		snap.ProfileSummary = &ProfileSummary{
			Name:          st.Profile.Name,
			Endpoint:      st.Profile.Endpoint,
			InitialPort:   st.Profile.Port,
			ClientIP:      st.Profile.ClientIP,
			DNS:           append([]string(nil), st.Profile.DNS...),
			RendezvousURL: st.Profile.RendezvousURL,
			SNI:           st.Profile.SNI,
			Pinned:        len(st.Profile.Pins) > 0,
			PinCount:      len(st.Profile.Pins),
			DefaultRoute:  st.Profile.RouteMode,
			DefaultTransp: st.Profile.TransportMode,
			HasPSK:        strings.TrimSpace(st.Profile.PresharedKey) != "",
			HasObfs:       strings.TrimSpace(st.Profile.ObfsKey) != "",
		}
	}
	if tunnel != nil {
		snap.Gateway = tunnel.PhysicalGatewaySummary()
	}
	return snap
}

// ExportDiagnostics returns a redacted diagnostic report containing zero credentials or tokens.
func (c *Controller) ExportDiagnostics() DiagnosticBundle {
	st := c.store.Snapshot()
	var preview []string
	if _, allowed, err := ComputeTunnelRoutes(st); err == nil {
		for _, p := range allowed {
			preview = append(preview, p.String())
		}
	}
	return DiagnosticBundle{
		GeneratedAt:   c.now(),
		Status:        c.Status(),
		RoutePreview:  preview,
		CustomMode:    st.CustomMode,
		CustomCIDRs:   append([]string(nil), st.CustomCIDRs...),
		CustomDomains: append([]string(nil), st.CustomDomains...),
		RecentLogs:    c.logs.Entries(100),
	}
}

func (c *Controller) promoteToPhase2Locked() error {
	st := c.store.Snapshot()
	c.mu.RLock()
	tunnel := c.tunnel
	c.mu.RUnlock()
	if tunnel == nil {
		return errors.New("no active tunnel")
	}

	_, allowedRoutes, err := ComputeTunnelRoutes(st)
	if err != nil {
		return err
	}
	cidrs, _ := route.ParseCIDRList(st.CustomCIDRs)
	matcher, _ := route.NewDomainMatcher(st.CustomDomains)

	profileDNS := parseAddrSlice(st.Profile.DNS)
	if len(profileDNS) == 0 {
		profileDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	tunnelDNSUp := profileDNS[0].String() + ":53"

	c.stopProxiesLocked()
	var adapterDNS []netip.Addr = profileDNS

	if st.RouteMode == proto.RouteModeCustom && len(st.CustomDomains) > 0 && st.DNSProxyEnabled {
		dnsPx := route.NewDNSProxy(route.DNSProxyConfig{
			ListenAddr:     st.DNSProxyListenAddr,
			DirectUpstream: st.DirectDNS,
			TunnelUpstream: tunnelDNSUp,
			CustomMode:     st.CustomMode,
			Matcher:        matcher,
			OnResolved: func(_ string, target route.RouteTarget, ips []netip.Addr, ttl time.Duration) {
				viaTunnel := target == route.RouteTargetTunnel
				for _, ip := range ips {
					_ = tunnel.AddDynamicRoute(ip, viaTunnel, ttl)
				}
			},
			OnLog: func(lvl, msg string) { c.logs.Logf(lvl, "dnsproxy", "%s", msg) },
		})
		if err := dnsPx.Start(); err != nil {
			c.logs.Warn("dnsproxy", "start local DNS split proxy (%s) failed (%v); falling back to profile DNS", st.DNSProxyListenAddr, err)
		} else {
			c.mu.Lock()
			c.dnsProxy = dnsPx
			c.mu.Unlock()
			if host, portStr, sErr := net.SplitHostPort(dnsPx.Addr()); sErr == nil && portStr == "53" {
				if addr, aErr := netip.ParseAddr(host); aErr == nil {
					adapterDNS = []netip.Addr{addr}
				}
			}
			c.logs.Info("dnsproxy", "local DNS split proxy listening on %s", dnsPx.Addr())
		}
	}

	if st.LocalProxyEnabled {
		localPx := route.NewLocalProxy(route.LocalProxyConfig{
			ListenAddr:  st.LocalProxyAddr,
			Mode:        st.LocalProxyMode,
			CustomMode:  st.CustomMode,
			Matcher:     matcher,
			CustomCIDRs: cidrs,
			OnLog:       func(lvl, msg string) { c.logs.Logf(lvl, "localproxy", "%s", msg) },
		})
		if err := localPx.Start(); err != nil {
			c.logs.Warn("localproxy", "start local SOCKS5/HTTP proxy (%s) failed: %v", st.LocalProxyAddr, err)
		} else {
			c.mu.Lock()
			c.localProxy = localPx
			c.mu.Unlock()
			c.logs.Info("localproxy", "mixed SOCKS5/HTTP proxy listening on %s (mode=%s)", localPx.Addr(), st.LocalProxyMode)
		}
	}

	killSwitch := st.KillSwitch && st.RouteMode == proto.RouteModeGlobal
	if err := tunnel.ApplyPhase2Routes(allowedRoutes, adapterDNS, killSwitch); err != nil {
		return err
	}

	routeStrs := make([]string, 0, len(allowedRoutes))
	for _, r := range allowedRoutes {
		routeStrs = append(routeStrs, r.String())
	}

	c.mu.Lock()
	c.connState = StateConnected
	c.lastError = ""
	c.appliedRoutes = routeStrs
	c.mu.Unlock()
	return nil
}

func (c *Controller) waitForFreshHandshake(ctx context.Context, tunnel ClientTunnelBackend, attemptStart time.Time, timeout time.Duration) bool {
	start := time.Now()
	deadline := start.Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	c.mu.RLock()
	sPub := c.serverPub
	c.mu.RUnlock()
	repulsed := false

	for {
		if dev, err := tunnel.Status(); err == nil && len(dev.Peers) > 0 {
			ps := dev.Peers[0]
			if ps.HasHandshake && !ps.LastHandshake.Before(attemptStart.Add(-1*time.Second)) {
				c.mu.Lock()
				c.hasHandshake = true
				c.lastHandshake = ps.LastHandshake
				c.rxBytes = ps.RxBytes
				c.txBytes = ps.TxBytes
				c.mu.Unlock()
				return true
			}
		}
		if !repulsed && time.Since(start) >= 800*time.Millisecond {
			repulsed = true
			_ = tunnel.PulseHandshake(sPub, 25)
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (c *Controller) startSessionLoops(sessionCtx context.Context, rvClient *RendezvousClient, tunnel ClientTunnelBackend) {
	c.sessionWG.Add(2)
	go func() {
		defer c.sessionWG.Done()
		rvClient.RunMonitor(sessionCtx, MonitorCallbacks{
			ActivePort: func() uint16 {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return c.activePort
			},
			HandshakeStatus: func() (time.Time, bool) {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return c.lastHandshake, c.hasHandshake
			},
			TrafficStats: func() (uint64, uint64) {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return c.rxBytes, c.txBytes
			},
			ConnectedAt: func() time.Time {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return c.connectedAt
			},
			OnNewPort: func(port uint16, epoch int64, source string) error {
				c.mu.RLock()
				sPub := c.serverPub
				epIP := c.endpointIP
				oldPort := c.activePort
				curTr := c.activeTransport
				obfsPx := c.obfsProxy
				c.mu.RUnlock()

				switch {
				case curTr == "tls443":
					// Active :443 TLS tunnel does not depend on UDP port; just update stored port/epoch.
				case curTr == "obfs_udp" && obfsPx != nil:
					if err := obfsPx.UpdateRemote(netip.AddrPortFrom(epIP, port)); err != nil {
						return err
					}
					_ = tunnel.PulseHandshake(sPub, 25)
				default:
					ep := netip.AddrPortFrom(epIP, port)
					if err := tunnel.UpdateEndpoint(sPub, ep, 25, true); err != nil {
						return err
					}
				}
				c.mu.Lock()
				c.activePort = port
				c.activeEpoch = epoch
				c.mu.Unlock()

				_, _ = c.store.Update(func(cur *ClientState) error {
					cur.LastPort = port
					cur.LastEpoch = epoch
					return nil
				})
				c.logs.Info("rendezvous", "hot-switched endpoint UDP %d -> %d (epoch=%d, via=%s, transport=%s)",
					oldPort, port, epoch, source, curTr)
				return nil
			},
			OnDPIBlackhole: func(reason string) bool {
				return c.tryAutoFallbackToTLS443(sessionCtx, tunnel, reason)
			},
			IsTLS443Active: func() bool {
				c.mu.RLock()
				defer c.mu.RUnlock()
				return c.activeTransport == "tls443"
			},
			OnEvent: func(res LookupResult, err error) {
				c.recordLookup(res, err)
			},
			Logf: func(lvl, msg string) {
				c.logs.Logf(lvl, "rendezvous", "%s", msg)
			},
		})
	}()

	go func() {
		defer c.sessionWG.Done()
		sampleInterval := 250 * time.Millisecond
		ticker := time.NewTicker(sampleInterval)
		defer ticker.Stop()

		var (
			lastSampleTime = time.Now()
			prevRx, prevTx uint64
		)
		for {
			select {
			case <-sessionCtx.Done():
				return
			case now := <-ticker.C:
				dev, err := tunnel.Status()
				if err != nil || len(dev.Peers) == 0 {
					continue
				}
				ps := dev.Peers[0]
				elapsed := now.Sub(lastSampleTime).Seconds()
				if elapsed <= 0 {
					elapsed = 0.25
				}

				c.mu.Lock()
				var rxRate, txRate uint64
				if ps.RxBytes >= prevRx {
					rxRate = uint64(float64(ps.RxBytes-prevRx) / elapsed)
				}
				if ps.TxBytes >= prevTx {
					txRate = uint64(float64(ps.TxBytes-prevTx) / elapsed)
				}
				prevRx, prevTx = ps.RxBytes, ps.TxBytes
				lastSampleTime = now

				c.rxBytes = ps.RxBytes
				c.txBytes = ps.TxBytes
				c.rxRateBps = rxRate
				c.txRateBps = txRate
				if ps.HasHandshake {
					c.hasHandshake = true
					c.lastHandshake = ps.LastHandshake
				}
				st := c.connState
				attemptStart := c.attemptStart
				freshHS := ps.HasHandshake && !ps.LastHandshake.Before(attemptStart.Add(-1*time.Second))
				c.mu.Unlock()

				if st == StateSafeProtected && freshHS {
					// Auto-promote once self-healing recovers a working handshake!
					go func() {
						c.opMu.Lock()
						defer c.opMu.Unlock()
						if c.currentConnState() == StateSafeProtected {
							if err := c.promoteToPhase2Locked(); err != nil {
								c.logs.Error("safe_connect", "auto-promotion to Phase 2 failed: %v", err)
							} else {
								c.logs.Info("safe_connect", "handshake recovered; automatically promoted from Safe Protected to Connected")
							}
						}
					}()
				}
			}
		}
	}()
}

func (c *Controller) disconnectLocked(reason string) {
	c.stopSessionLoopsLocked()
	c.stopProxiesLocked()
	c.stopTransportBridgesLocked()

	c.mu.Lock()
	tunnel := c.tunnel
	c.tunnel = nil
	c.rvClient = nil
	wasConnected := c.connState != StateDisconnected
	c.mu.Unlock()

	if tunnel != nil {
		_ = tunnel.Close()
	}
	c.resetRuntimeState(StateDisconnected, "")
	if wasConnected && reason != "" {
		c.logs.Info("client", "disconnected (%s)", reason)
	}
}

func (c *Controller) stopSessionLoopsLocked() {
	c.mu.Lock()
	cancel := c.sessionCancel
	c.sessionCancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.sessionWG.Wait()
}

func (c *Controller) stopProxiesLocked() {
	c.mu.Lock()
	dnsPx := c.dnsProxy
	localPx := c.localProxy
	c.dnsProxy = nil
	c.localProxy = nil
	c.mu.Unlock()

	if dnsPx != nil {
		_ = dnsPx.Stop()
	}
	if localPx != nil {
		_ = localPx.Stop()
	}
}

func (c *Controller) stopTransportBridgesLocked() {
	c.mu.Lock()
	obfsPx := c.obfsProxy
	tlsBr := c.tlsBridge
	c.obfsProxy = nil
	c.tlsBridge = nil
	c.activeTransport = ""
	c.mu.Unlock()

	if obfsPx != nil {
		_ = obfsPx.Close()
	}
	if tlsBr != nil {
		_ = tlsBr.Close()
	}
}

func selectInitialTransport(mode proto.TransportMode, profile *proto.PairingPayload) string {
	hasObfs := profile != nil && strings.TrimSpace(profile.ObfsKey) != ""
	switch mode {
	case proto.TransportModeRawUDP:
		return "raw_udp"
	case proto.TransportModeTLS443:
		return "tls443"
	case proto.TransportModeObfsUDP:
		if hasObfs {
			return "obfs_udp"
		}
		return "raw_udp"
	default: // auto
		if hasObfs {
			return "obfs_udp"
		}
		return "raw_udp"
	}
}

func (c *Controller) tryAutoFallbackToTLS443(ctx context.Context, tunnel ClientTunnelBackend, reason string) bool {
	st := c.store.Snapshot()
	if st.TransportMode != proto.TransportModeAuto || st.Profile == nil {
		return false
	}

	c.mu.RLock()
	curTr := c.activeTransport
	rvIP := c.rvIP
	cPriv := c.clientPriv
	sPub := c.serverPub
	psk := c.psk
	c.mu.RUnlock()

	if curTr == "tls443" {
		return false
	}
	if c.opts.NoTunnel {
		c.mu.Lock()
		c.activeTransport = "tls443"
		c.mu.Unlock()
		c.logs.Warn("tls443", "auto-fallback switched to :443 TLS tunnel (reason=%s, simulated)", reason)
		return true
	}

	br, err := tlsbridge.NewClientBridge(tlsbridge.ClientConfig{
		RendezvousURL: st.Profile.RendezvousURL,
		ServerIP:      rvIP,
		SNI:           st.Profile.SNI,
		Pins:          st.Profile.Pins,
		ClientPriv:    cPriv,
		ServerPub:     sPub,
		PSK:           psk,
		Logf:          func(lvl, msg string) { c.logs.Logf(lvl, "tls443", "%s", msg) },
	})
	if err != nil {
		c.logs.Warn("tls443", "auto-fallback init failed: %v", err)
		return false
	}
	if !br.WaitConnected(ctx, 5*time.Second) {
		_ = br.Close()
		c.logs.Warn("tls443", "auto-fallback to :443 TLS tunnel timed out (server may not support or enable TLS-443)")
		return false
	}

	if err := tunnel.UpdateEndpoint(sPub, br.LocalAddrPort(), 25, true); err != nil {
		_ = br.Close()
		c.logs.Warn("tls443", "auto-fallback UpdateEndpoint failed: %v", err)
		return false
	}

	c.mu.Lock()
	oldObfs := c.obfsProxy
	oldTLS := c.tlsBridge
	c.obfsProxy = nil
	c.tlsBridge = br
	c.activeTransport = "tls443"
	c.mu.Unlock()

	if oldObfs != nil {
		_ = oldObfs.Close()
	}
	if oldTLS != nil {
		_ = oldTLS.Close()
	}
	c.logs.Warn("tls443", "auto-fallback switched to :443 TLS tunnel seamlessly (reason=%s)", reason)
	return true
}

func (c *Controller) resetRuntimeState(state ConnectionState, errMsg string) {
	c.mu.Lock()
	c.connState = state
	c.lastError = errMsg
	c.activeTransport = ""
	c.activePort = 0
	c.activeEpoch = 0
	c.connectedAt = time.Time{}
	c.hasHandshake = false
	c.lastHandshake = time.Time{}
	c.rxBytes = 0
	c.txBytes = 0
	c.rxRateBps = 0
	c.txRateBps = 0
	c.appliedRoutes = nil
	c.mu.Unlock()
}

func (c *Controller) currentConnState() ConnectionState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connState
}

func (c *Controller) recordLookup(res LookupResult, err error) {
	cp := res
	if err != nil && cp.Status == "" {
		cp.Status = err.Error()
	}
	c.mu.Lock()
	c.lastLookup = &cp
	c.mu.Unlock()
}

func (c *Controller) makeTunnelBackend() ClientTunnelBackend {
	if c.opts.TunnelFactory != nil {
		return c.opts.TunnelFactory()
	}
	if c.opts.NoTunnel {
		return NewMemoryClientTunnel()
	}
	return newPlatformClientTunnel(c.logs)
}

func resolveServerBypassIPs(ctx context.Context, profile *proto.PairingPayload) (epIP netip.Addr, rvIP netip.Addr, bypass []netip.Addr, err error) {
	epIP, err = resolveHostIPv4(ctx, profile.Endpoint)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, nil, fmt.Errorf("resolve server endpoint %q: %w", profile.Endpoint, err)
	}
	rvIP = epIP
	seen := map[netip.Addr]bool{epIP: true}
	bypass = []netip.Addr{epIP}

	if parsed, uErr := url.Parse(profile.RendezvousURL); uErr == nil {
		if rvHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(parsed.Hostname()), "]"), "["); rvHost != "" {
			// If RendezvousURL specifies an explicit IPv4 literal (e.g., separate host), bypass & dial it directly.
			// If RendezvousURL uses a domain while Endpoint is already an IPv4 address (standard WGX setup where
			// domain is used for TLS SNI / ACME cert), reuse epIP immediately with ZERO blocking DNS lookup!
			if addr, parseErr := netip.ParseAddr(rvHost); parseErr == nil && addr.Unmap().Is4() {
				rvIP = addr.Unmap()
				if !seen[rvIP] {
					seen[rvIP] = true
					bypass = append(bypass, rvIP)
				}
			} else if _, epIsIP := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(profile.Endpoint), "]"), "[")); epIsIP != nil && !strings.EqualFold(rvHost, profile.Endpoint) {
				if resolvedRV, rErr := resolveHostIPv4(ctx, rvHost); rErr == nil {
					rvIP = resolvedRV
					if !seen[resolvedRV] {
						seen[resolvedRV] = true
						bypass = append(bypass, resolvedRV)
					}
				}
			}
		}
	}
	return epIP, rvIP, bypass, nil
}

func directIPv4DialContext(targetIP netip.Addr) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if !targetIP.IsValid() {
		return nil
	}
	d := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return d.DialContext(ctx, network, addr)
		}
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(targetIP.String(), port))
	}
}

func resolveHostIPv4(ctx context.Context, host string) (netip.Addr, error) {
	trimmed := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		unmapped := addr.Unmap()
		if !unmapped.Is4() {
			return netip.Addr{}, fmt.Errorf("only IPv4 endpoints are currently supported (%s)", host)
		}
		return unmapped, nil
	}
	rCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(rCtx, "ip4", trimmed)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if a.Is4() {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 A record found for %q", host)
}

func parseAddrSlice(in []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

func compactLines(in []string) []string {
	out := make([]string, 0, len(in))
	for _, line := range in {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
