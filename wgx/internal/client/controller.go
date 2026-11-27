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

	"wgx/pkg/proto"
	"wgx/pkg/route"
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

// RoutingUpdate holds user-editable split-tunnel and proxy preferences.
type RoutingUpdate struct {
	RouteMode             proto.RouteMode  `json:"routeMode"`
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
	LastError       string                `json:"lastError,omitempty"`
	RouteMode       proto.RouteMode       `json:"routeMode"`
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
	DefaultRoute  proto.RouteMode `json:"defaultRoute"`
	HasPSK        bool            `json:"hasPsk"`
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
	dnsProxy        *route.DNSProxy
	localProxy      *route.LocalProxy
	rvClient        *RendezvousClient
	sessionCancel   context.CancelFunc
	sessionWG       sync.WaitGroup
	attemptStart    time.Time
	connectedAt     time.Time
	serverPub       proto.Key
	endpointIP      netip.Addr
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

	epIP, bypassIPs, err := resolveServerBypassIPs(ctx, st.Profile)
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

	rvClient, err := NewRendezvousClient(*st.Profile, nil, c.opts.RendezvousTiming)
	if err != nil {
		return err
	}

	c.mu.Lock()
	c.connState = StatePreflight
	c.lastError = ""
	c.serverPub = sPub
	c.endpointIP = epIP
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

	// Step 2: Start Phase 1 (VPN subnet route only — normal internet unaffected).
	tunnel := c.makeTunnelBackend()
	attemptStart := c.now()
	p1 := Phase1Params{
		InterfaceName:   st.InterfaceName,
		ClientIP:        clientIP,
		VPNSubnet:       vpnSubnet,
		EndpointIP:      epIP,
		EndpointPort:    activePort,
		PinnedBypassIPs: bypassIPs,
		PrivateKey:      cPriv,
		ServerPublicKey: sPub,
		PresharedKey:    psk,
		Keepalive:       25,
	}
	if err := tunnel.StartPhase1(p1); err != nil {
		_ = tunnel.Close()
		c.resetRuntimeState(StateDisconnected, err.Error())
		return fmt.Errorf("start WireGuard Phase 1: %w", err)
	}

	sessionCtx, sessionCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	c.tunnel = tunnel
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
		LastLookup:      lastLookupCopy,
		LastError:       lastErr,
		RouteMode:       st.RouteMode,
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
			HasPSK:        strings.TrimSpace(st.Profile.PresharedKey) != "",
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
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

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
				c.mu.RUnlock()

				ep := netip.AddrPortFrom(epIP, port)
				if err := tunnel.UpdateEndpoint(sPub, ep, 25, true); err != nil {
					return err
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
				c.logs.Info("rendezvous", "hot-switched endpoint UDP %d -> %d (epoch=%d, via=%s)",
					oldPort, port, epoch, source)
				return nil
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

func (c *Controller) resetRuntimeState(state ConnectionState, errMsg string) {
	c.mu.Lock()
	c.connState = state
	c.lastError = errMsg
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

func resolveServerBypassIPs(ctx context.Context, profile *proto.PairingPayload) (netip.Addr, []netip.Addr, error) {
	epIP, err := resolveHostIPv4(ctx, profile.Endpoint)
	if err != nil {
		return netip.Addr{}, nil, fmt.Errorf("resolve server endpoint %q: %w", profile.Endpoint, err)
	}
	seen := map[netip.Addr]bool{epIP: true}
	bypass := []netip.Addr{epIP}

	if parsed, uErr := url.Parse(profile.RendezvousURL); uErr == nil {
		if rvHost := parsed.Hostname(); rvHost != "" {
			if rvIP, rErr := resolveHostIPv4(ctx, rvHost); rErr == nil && !seen[rvIP] {
				seen[rvIP] = true
				bypass = append(bypass, rvIP)
			}
		}
	}
	return epIP, bypass, nil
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
