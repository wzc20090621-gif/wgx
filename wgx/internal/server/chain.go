package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"wgx/pkg/chainnat"
	"wgx/pkg/proto"
	"wgx/pkg/wgnt"
)

const (
	chainTunQueueSize   = 2048
	chainTunBatchSize   = 16
	chainUpstreamOnline = 180 * time.Second
)

// ChainedOptions configures a ChainedTunnelBackend (L3 dual-WGX relay on Hop 1).
type ChainedOptions struct {
	DownstreamSubnet      netip.Prefix
	DownstreamGatewayIP   netip.Addr
	DownstreamMTU         uint32
	DownstreamConfig      wgnt.DeviceConfig
	Upstream              UpstreamConfig
	UpstreamTiming        UpstreamRendezvousTiming
	OnUpstreamPortChanged func(port uint16, epoch int64)
	Logs                  *LogBuffer
}

// UpstreamStatusSnapshot is the redacted runtime status of the Hop 1 -> Hop 2 upstream tunnel.
type UpstreamStatusSnapshot struct {
	Configured      bool                  `json:"configured"`
	Enabled         bool                  `json:"enabled"`
	Active          bool                  `json:"active"`
	Connected       bool                  `json:"connected"`
	State           string                `json:"state"`
	Name            string                `json:"name,omitempty"`
	Endpoint        string                `json:"endpoint,omitempty"`
	ResolvedIP      string                `json:"resolvedIp,omitempty"`
	InitialPort     uint16                `json:"initialPort,omitempty"`
	ActivePort      uint16                `json:"activePort,omitempty"`
	ActiveEpoch     int64                 `json:"activeEpoch,omitempty"`
	ClientIP        string                `json:"clientIp,omitempty"`
	RendezvousURL   string                `json:"rendezvousUrl,omitempty"`
	SNI             string                `json:"sni,omitempty"`
	Pinned          bool                  `json:"pinned"`
	PinCount        int                   `json:"pinCount"`
	HasPSK          bool                  `json:"hasPsk"`
	MTU             uint32                `json:"mtu"`
	AllowPeerToPeer bool                  `json:"allowPeerToPeer"`
	LastHandshake   *time.Time            `json:"lastHandshake,omitempty"`
	RxBytes         uint64                `json:"rxBytes"`
	TxBytes         uint64                `json:"txBytes"`
	LastLookup      *UpstreamLookupResult `json:"lastLookup,omitempty"`
	LastError       string                `json:"lastError,omitempty"`
	NAT             chainnat.Stats        `json:"nat"`
}

// ChainedTunnelBackend implements TunnelBackend using two in-process wireguard-go devices
// bridged by chainnat.Router:
//   - Downstream device: accepts WGX clients on Hop 1's rotating UDP port.
//   - Upstream device: connects to Hop 2 using Hop 2's wgx://v1/... pairing URI with full
//     443 rendezvous self-healing and zero host OS routing table modifications.
type ChainedTunnelBackend struct {
	logs      *LogBuffer
	profile   proto.PairingPayload
	router    *chainnat.Router
	downTun   *memTunDevice
	upTun     *memTunDevice
	downDev   *device.Device
	upDev     *device.Device
	rvClient  *upstreamRendezvousClient
	onPortChg func(port uint16, epoch int64)

	upServerPubHex string
	upClientPriv   proto.Key
	upServerPub    proto.Key
	upPSK          proto.Key

	mu            sync.RWMutex
	downCfg       wgnt.DeviceConfig
	startedAt     time.Time
	resolvedIP    netip.Addr
	activePort    uint16
	activeEpoch   int64
	lastHandshake time.Time
	hasHandshake  bool
	rxBytes       uint64
	txBytes       uint64
	lastLookup    *UpstreamLookupResult
	lastError     string
	closed        bool

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewChainedTunnelBackend brings up both downstream and upstream wireguard-go devices,
// runs pre-flight rendezvous lookup against Hop 2, and starts background self-healing loops.
func NewChainedTunnelBackend(opts ChainedOptions) (*ChainedTunnelBackend, error) {
	if opts.Upstream.Profile == nil {
		return nil, errors.New("upstream pairing profile is required for chained mode")
	}
	profile := *opts.Upstream.Profile
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("invalid upstream profile: %w", err)
	}

	upClientPrefix, err := netip.ParsePrefix(profile.ClientIP)
	if err != nil || !upClientPrefix.Addr().Is4() {
		return nil, fmt.Errorf("invalid upstream IPv4 client address %q", profile.ClientIP)
	}
	upPriv, err := proto.ParseKeyBase64(profile.ClientPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("upstream client private key: %w", err)
	}
	upSrvPub, err := proto.ParseKeyBase64(profile.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("upstream server public key: %w", err)
	}
	var upPSK proto.Key
	if strings.TrimSpace(profile.PresharedKey) != "" {
		upPSK, err = proto.ParseKeyBase64(profile.PresharedKey)
		if err != nil {
			return nil, fmt.Errorf("upstream preshared key: %w", err)
		}
	}

	upMTU := int(opts.Upstream.MTU)
	if upMTU <= 0 {
		upMTU = defaultUpstreamMTU
	}
	downMTU := int(opts.DownstreamMTU)
	if downMTU <= 0 {
		downMTU = defaultMTU
	}

	router, err := chainnat.NewRouter(chainnat.Config{
		DownstreamSubnet:    opts.DownstreamSubnet,
		DownstreamGatewayIP: opts.DownstreamGatewayIP,
		UpstreamIP:          upClientPrefix.Addr(),
		UpstreamMTU:         upMTU,
		AllowPeerToPeer:     opts.Upstream.AllowPeerToPeer,
	})
	if err != nil {
		return nil, err
	}

	// Pre-resolve Hop 2 rendezvous IPv4 so Hop 1 -> Hop 2 rendezvous never deadlocks on DNS issues.
	// When Hop 2's Endpoint is already an IPv4 literal while RendezvousURL uses a domain (TLS SNI/ACME),
	// reuse the endpoint IP directly with zero blocking DNS lookup.
	var rvDial func(ctx context.Context, network, addr string) (net.Conn, error)
	var rvTargetIP netip.Addr
	epTrim := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(profile.Endpoint), "]"), "[")
	if epLiteral, epErr := netip.ParseAddr(epTrim); epErr == nil && epLiteral.Unmap().Is4() {
		rvTargetIP = epLiteral.Unmap()
	}
	if parsedRV, uErr := url.Parse(profile.RendezvousURL); uErr == nil && parsedRV.Hostname() != "" {
		rvHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(parsedRV.Hostname()), "]"), "[")
		if rvLiteral, lErr := netip.ParseAddr(rvHost); lErr == nil && rvLiteral.Unmap().Is4() {
			rvTargetIP = rvLiteral.Unmap()
		} else if !rvTargetIP.IsValid() {
			rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if rvIP, rErr := resolveUpstreamIPv4(rCtx, rvHost); rErr == nil && rvIP.IsValid() {
				rvTargetIP = rvIP
			}
			rCancel()
		}
	}
	if rvTargetIP.IsValid() {
		d := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
		rvDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, sErr := net.SplitHostPort(addr)
			if sErr != nil {
				return d.DialContext(ctx, network, addr)
			}
			return d.DialContext(ctx, "tcp4", net.JoinHostPort(rvTargetIP.String(), port))
		}
	}

	rvClient, err := newUpstreamRendezvousClientWithDial(profile, rvDial, opts.UpstreamTiming)
	if err != nil {
		return nil, fmt.Errorf("init upstream rendezvous client: %w", err)
	}

	b := &ChainedTunnelBackend{
		logs:           opts.Logs,
		profile:        profile,
		router:         router,
		rvClient:       rvClient,
		onPortChg:      opts.OnUpstreamPortChanged,
		upServerPubHex: hex.EncodeToString(upSrvPub[:]),
		upClientPriv:   upPriv,
		upServerPub:    upSrvPub,
		upPSK:          upPSK,
		downCfg:        opts.DownstreamConfig,
		startedAt:      time.Now().UTC(),
	}

	b.downTun = newMemTunDevice("wgx_chain_down", downMTU, func(pkt []byte) {
		out, dir := b.router.ProcessFromDownstream(pkt)
		switch dir {
		case chainnat.ToUpstream:
			b.upTun.Enqueue(out)
		case chainnat.ToDownstream:
			b.downTun.Enqueue(out)
		}
	})
	b.upTun = newMemTunDevice("wgx_chain_up", upMTU, func(pkt []byte) {
		out, dir := b.router.ProcessFromUpstream(pkt)
		if dir == chainnat.ToDownstream {
			b.downTun.Enqueue(out)
		}
	})

	downLogger := newWGLogger(opts.Logs, "chain-down")
	upLogger := newWGLogger(opts.Logs, "chain-up")

	b.downDev = device.NewDevice(b.downTun, conn.NewDefaultBind(), downLogger)
	b.upDev = device.NewDevice(b.upTun, conn.NewDefaultBind(), upLogger)

	cleanup := true
	defer func() {
		if cleanup {
			b.downDev.Close()
			b.upDev.Close()
		}
	}()

	if err := b.downDev.IpcSet(encodeDeviceConfigUAPI(opts.DownstreamConfig)); err != nil {
		return nil, fmt.Errorf("configure downstream WireGuard device: %w", err)
	}
	if err := b.downDev.Up(); err != nil {
		return nil, fmt.Errorf("bring up downstream WireGuard device: %w", err)
	}

	// Pre-flight read-only port lookup against Hop 2 before configuring upstream peer.
	activePort := opts.Upstream.LastPort
	if activePort == 0 {
		activePort = profile.Port
	}
	activeEpoch := opts.Upstream.LastEpoch

	preflightCtx, preflightCancel := context.WithTimeout(context.Background(), 4*time.Second)
	res, lookupErr := rvClient.Lookup(preflightCtx, 4*time.Second)
	preflightCancel()
	b.recordLookup(res, lookupErr)
	if lookupErr == nil && res.Port > 0 {
		activePort = res.Port
		if res.Epoch > 0 {
			activeEpoch = res.Epoch
		}
		if opts.OnUpstreamPortChanged != nil {
			opts.OnUpstreamPortChanged(activePort, activeEpoch)
		}
		if opts.Logs != nil {
			opts.Logs.Info("upstream", "pre-flight Hop 2 lookup aligned UDP port %d (epoch=%d, rtt=%s)",
				activePort, activeEpoch, res.Latency.Round(time.Millisecond))
		}
	} else if opts.Logs != nil {
		opts.Logs.Warn("upstream", "pre-flight Hop 2 lookup failed (%v); falling back to port %d", lookupErr, activePort)
	}

	b.activePort = activePort
	b.activeEpoch = activeEpoch

	resCtx, resCancel := context.WithTimeout(context.Background(), 4*time.Second)
	epIP, resErr := resolveUpstreamIPv4(resCtx, profile.Endpoint)
	resCancel()
	if resErr != nil {
		b.lastError = fmt.Sprintf("resolve Hop 2 endpoint %q failed: %v", profile.Endpoint, resErr)
		if opts.Logs != nil {
			opts.Logs.Warn("upstream", "%s (will retry in background)", b.lastError)
		}
		// Configure upstream private key without endpoint yet; monitor loop will resolve and update.
		if err := b.upDev.IpcSet(b.buildUpstreamUAPI(netip.Addr{}, 0)); err != nil {
			return nil, fmt.Errorf("configure upstream WireGuard device: %w", err)
		}
	} else {
		b.resolvedIP = epIP
		if err := b.upDev.IpcSet(b.buildUpstreamUAPI(epIP, activePort)); err != nil {
			return nil, fmt.Errorf("configure upstream WireGuard device: %w", err)
		}
	}

	if err := b.upDev.Up(); err != nil {
		return nil, fmt.Errorf("bring up upstream WireGuard device: %w", err)
	}
	if b.resolvedIP.IsValid() {
		_ = b.pulseUpstreamHandshake()
	}

	runCtx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.startLoops(runCtx)

	cleanup = false
	if opts.Logs != nil {
		opts.Logs.Info("chain", "L3 dual-WGX chained engine started (downstream udp:%d -> Hop 2 %s:%d, mtu=%d)",
			opts.DownstreamConfig.ListenPort, profile.Endpoint, activePort, upMTU)
	}
	return b, nil
}

// ApplyConfig pushes an updated downstream interface + peer set into the downstream wireguard-go device.
func (b *ChainedTunnelBackend) ApplyConfig(cfg wgnt.DeviceConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("chained backend is closed")
	}
	if err := b.downDev.IpcSet(encodeDeviceConfigUAPI(cfg)); err != nil {
		return err
	}
	b.downCfg = cfg
	return nil
}

// UpdateListenPort hot-swaps Hop 1's downstream UDP listen port without disturbing the Hop 2 upstream tunnel.
func (b *ChainedTunnelBackend) UpdateListenPort(port uint16) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return errors.New("chained backend is closed")
	}
	if err := b.downDev.IpcSet(fmt.Sprintf("listen_port=%d\n", port)); err != nil {
		return err
	}
	b.downCfg.ListenPort = port
	return nil
}

// Status reads Hop 1's live downstream listen port and per-peer handshake/byte counters.
func (b *ChainedTunnelBackend) Status() (wgnt.DeviceStatus, error) {
	b.mu.RLock()
	closed := b.closed
	downDev := b.downDev
	b.mu.RUnlock()
	if closed || downDev == nil {
		return wgnt.DeviceStatus{}, errors.New("chained backend is closed")
	}
	raw, err := downDev.IpcGet()
	if err != nil {
		return wgnt.DeviceStatus{}, err
	}
	return parseDeviceStatusUAPI(raw), nil
}

// Close shuts down background loops and closes both downstream and upstream wireguard-go devices.
func (b *ChainedTunnelBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	cancel := b.cancel
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	b.wg.Wait()

	if b.downDev != nil {
		b.downDev.Close()
	}
	if b.upDev != nil {
		b.upDev.Close()
	}
	return nil
}

// UpdateNATConfig hot-updates the L3 NAT router's MTU and peer-to-peer policy without interrupting sessions.
func (b *ChainedTunnelBackend) UpdateNATConfig(mtu uint32, allowPeerToPeer bool) error {
	if err := b.router.UpdateConfig(int(mtu), allowPeerToPeer); err != nil {
		return err
	}
	b.upTun.SetMTU(int(mtu))
	return nil
}

// SyncUpstream performs an immediate read-only 443 rendezvous lookup against Hop 2,
// re-resolves the Hop 2 endpoint if needed, applies any port/IP update, and pulses handshake.
func (b *ChainedTunnelBackend) SyncUpstream(ctx context.Context) (UpstreamLookupResult, error) {
	res, err := b.rvClient.Lookup(ctx, 5*time.Second)
	b.recordLookup(res, err)
	if err != nil {
		b.setLastError(err.Error())
		return res, err
	}
	if res.Port > 0 {
		if applyErr := b.applyUpstreamEndpoint(ctx, res.Port, res.Epoch, "manual-sync"); applyErr != nil {
			b.setLastError(applyErr.Error())
			return res, applyErr
		}
	} else {
		_ = b.pulseUpstreamHandshake()
	}
	b.setLastError("")
	return res, nil
}

// UpstreamStatus returns live redacted status for the Hop 2 upstream tunnel and in-process L3 NAT router.
func (b *ChainedTunnelBackend) UpstreamStatus(cfg UpstreamConfig) UpstreamStatusSnapshot {
	b.refreshUpstreamStats()

	b.mu.RLock()
	resolvedIP := b.resolvedIP
	activePort := b.activePort
	activeEpoch := b.activeEpoch
	hasHS := b.hasHandshake
	lastHS := b.lastHandshake
	rxBytes := b.rxBytes
	txBytes := b.txBytes
	lastErr := b.lastError
	var lookupCopy *UpstreamLookupResult
	if b.lastLookup != nil {
		v := *b.lastLookup
		lookupCopy = &v
	}
	b.mu.RUnlock()

	now := time.Now().UTC()
	connected := hasHS && now.Sub(lastHS) <= chainUpstreamOnline
	state := "connecting"
	if connected {
		state = "connected"
	} else if lastErr != "" {
		state = "degraded"
	}

	snap := UpstreamStatusSnapshot{
		Configured:      true,
		Enabled:         cfg.Enabled,
		Active:          true,
		Connected:       connected,
		State:           state,
		Name:            b.profile.Name,
		Endpoint:        b.profile.Endpoint,
		InitialPort:     b.profile.Port,
		ActivePort:      activePort,
		ActiveEpoch:     activeEpoch,
		ClientIP:        b.profile.ClientIP,
		RendezvousURL:   b.profile.RendezvousURL,
		SNI:             b.profile.SNI,
		Pinned:          len(b.profile.Pins) > 0,
		PinCount:        len(b.profile.Pins),
		HasPSK:          strings.TrimSpace(b.profile.PresharedKey) != "",
		MTU:             uint32(b.router.EffectiveMTU()),
		AllowPeerToPeer: cfg.AllowPeerToPeer,
		RxBytes:         rxBytes,
		TxBytes:         txBytes,
		LastLookup:      lookupCopy,
		LastError:       lastErr,
		NAT:             b.router.Stats(),
	}
	if resolvedIP.IsValid() {
		snap.ResolvedIP = resolvedIP.String()
	}
	if hasHS {
		t := lastHS
		snap.LastHandshake = &t
	}
	return snap
}

func (b *ChainedTunnelBackend) startLoops(ctx context.Context) {
	b.wg.Add(2)

	// Loop 1: Hop 2 self-healing rendezvous monitor (read-first -> state=down -> hot endpoint swap).
	go func() {
		defer b.wg.Done()
		b.rvClient.RunMonitor(ctx, upstreamMonitorCallbacks{
			ActivePort: func() uint16 {
				b.mu.RLock()
				defer b.mu.RUnlock()
				return b.activePort
			},
			HandshakeStatus: func() (time.Time, bool) {
				b.refreshUpstreamStats()
				b.mu.RLock()
				defer b.mu.RUnlock()
				return b.lastHandshake, b.hasHandshake
			},
			TrafficStats: func() (uint64, uint64) {
				b.mu.RLock()
				defer b.mu.RUnlock()
				return b.rxBytes, b.txBytes
			},
			StartedAt: func() time.Time {
				b.mu.RLock()
				defer b.mu.RUnlock()
				return b.startedAt
			},
			OnNewPort: func(port uint16, epoch int64, source string) error {
				return b.applyUpstreamEndpoint(ctx, port, epoch, source)
			},
			OnEvent: func(res UpstreamLookupResult, err error) {
				b.recordLookup(res, err)
				if err != nil {
					b.setLastError(err.Error())
				} else {
					b.setLastError("")
				}
			},
			Logf: func(level, msg string) {
				if b.logs != nil {
					b.logs.Logf(level, "upstream", "%s", msg)
				}
			},
		})
	}()

	// Loop 2: Periodic upstream telemetry polling & NAT table reaping.
	go func() {
		defer b.wg.Done()
		statsTicker := time.NewTicker(2 * time.Second)
		reapTicker := time.NewTicker(15 * time.Second)
		defer statsTicker.Stop()
		defer reapTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-statsTicker.C:
				b.refreshUpstreamStats()
				// If initial DNS resolution failed, retry periodically.
				b.mu.RLock()
				needResolve := !b.resolvedIP.IsValid()
				curPort := b.activePort
				curEpoch := b.activeEpoch
				b.mu.RUnlock()
				if needResolve && curPort > 0 {
					if err := b.applyUpstreamEndpoint(ctx, curPort, curEpoch, "dns-retry"); err == nil {
						b.setLastError("")
					}
				}
			case <-reapTicker.C:
				b.router.ReapExpired()
			}
		}
	}()
}

func (b *ChainedTunnelBackend) applyUpstreamEndpoint(ctx context.Context, port uint16, epoch int64, source string) error {
	epIP, err := resolveUpstreamIPv4(ctx, b.profile.Endpoint)
	if err != nil {
		b.mu.RLock()
		fallback := b.resolvedIP
		b.mu.RUnlock()
		if !fallback.IsValid() {
			return fmt.Errorf("resolve Hop 2 endpoint %q: %w", b.profile.Endpoint, err)
		}
		epIP = fallback
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("chained backend is closed")
	}
	oldPort := b.activePort
	ep := netip.AddrPortFrom(epIP, port)
	uapi := fmt.Sprintf(
		"public_key=%s\nupdate_only=true\nendpoint=%s\npersistent_keepalive_interval=25\n",
		b.upServerPubHex, ep.String(),
	)
	if err := b.upDev.IpcSet(uapi); err != nil {
		b.mu.Unlock()
		return fmt.Errorf("update Hop 2 endpoint %s: %w", ep, err)
	}
	b.resolvedIP = epIP
	b.activePort = port
	if epoch > 0 {
		b.activeEpoch = epoch
	}
	b.mu.Unlock()

	_ = b.pulseUpstreamHandshake()
	if b.onPortChg != nil {
		b.onPortChg(port, epoch)
	}
	if b.logs != nil {
		b.logs.Info("upstream", "hot-switched Hop 2 endpoint %s UDP %d -> %d (epoch=%d, via=%s)",
			epIP, oldPort, port, epoch, source)
	}
	return nil
}

func (b *ChainedTunnelBackend) pulseUpstreamHandshake() error {
	b.mu.RLock()
	closed := b.closed
	upDev := b.upDev
	b.mu.RUnlock()
	if closed || upDev == nil {
		return nil
	}
	_ = upDev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npersistent_keepalive_interval=0\n", b.upServerPubHex))
	_ = upDev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npersistent_keepalive_interval=1\n", b.upServerPubHex))
	return upDev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\npersistent_keepalive_interval=25\n", b.upServerPubHex))
}

func (b *ChainedTunnelBackend) refreshUpstreamStats() {
	b.mu.RLock()
	closed := b.closed
	upDev := b.upDev
	b.mu.RUnlock()
	if closed || upDev == nil {
		return
	}
	raw, err := upDev.IpcGet()
	if err != nil {
		return
	}
	dev := parseDeviceStatusUAPI(raw)
	if len(dev.Peers) == 0 {
		return
	}
	ps := dev.Peers[0]
	b.mu.Lock()
	b.rxBytes = ps.RxBytes
	b.txBytes = ps.TxBytes
	if ps.HasHandshake {
		b.hasHandshake = true
		b.lastHandshake = ps.LastHandshake
	}
	b.mu.Unlock()
}

func (b *ChainedTunnelBackend) buildUpstreamUAPI(epIP netip.Addr, port uint16) string {
	var sb strings.Builder
	sb.WriteString("private_key=")
	sb.WriteString(hex.EncodeToString(b.upClientPriv[:]))
	sb.WriteString("\nlisten_port=0\nreplace_peers=true\n")
	sb.WriteString("public_key=")
	sb.WriteString(b.upServerPubHex)
	sb.WriteByte('\n')
	if !b.upPSK.IsZero() {
		sb.WriteString("preshared_key=")
		sb.WriteString(hex.EncodeToString(b.upPSK[:]))
		sb.WriteByte('\n')
	}
	if epIP.IsValid() && port > 0 {
		sb.WriteString("endpoint=")
		sb.WriteString(netip.AddrPortFrom(epIP, port).String())
		sb.WriteByte('\n')
	}
	sb.WriteString("persistent_keepalive_interval=25\n")
	sb.WriteString("replace_allowed_ips=true\n")
	sb.WriteString("allowed_ip=0.0.0.0/0\n")
	return sb.String()
}

func (b *ChainedTunnelBackend) recordLookup(res UpstreamLookupResult, err error) {
	cp := res
	if err != nil && cp.Status == "" {
		cp.Status = err.Error()
	}
	b.mu.Lock()
	b.lastLookup = &cp
	b.mu.Unlock()
}

func (b *ChainedTunnelBackend) setLastError(msg string) {
	b.mu.Lock()
	b.lastError = msg
	b.mu.Unlock()
}

// BuildStaticUpstreamStatus builds an UpstreamStatusSnapshot when chained mode is disabled
// or running in --no-tunnel mode without an active ChainedTunnelBackend.
func BuildStaticUpstreamStatus(cfg UpstreamConfig, noTunnel bool) UpstreamStatusSnapshot {
	snap := UpstreamStatusSnapshot{
		Configured:      cfg.Profile != nil,
		Enabled:         cfg.Enabled,
		Active:          false,
		Connected:       false,
		State:           "disabled",
		MTU:             cfg.MTU,
		AllowPeerToPeer: cfg.AllowPeerToPeer,
	}
	if cfg.Profile != nil {
		snap.Name = cfg.Profile.Name
		snap.Endpoint = cfg.Profile.Endpoint
		snap.InitialPort = cfg.Profile.Port
		snap.ActivePort = cfg.LastPort
		if snap.ActivePort == 0 {
			snap.ActivePort = cfg.Profile.Port
		}
		snap.ActiveEpoch = cfg.LastEpoch
		snap.ClientIP = cfg.Profile.ClientIP
		snap.RendezvousURL = cfg.Profile.RendezvousURL
		snap.SNI = cfg.Profile.SNI
		snap.Pinned = len(cfg.Profile.Pins) > 0
		snap.PinCount = len(cfg.Profile.Pins)
		snap.HasPSK = strings.TrimSpace(cfg.Profile.PresharedKey) != ""
		if cfg.Enabled {
			if noTunnel {
				snap.State = "mock"
			} else {
				snap.State = "inactive"
			}
		}
	}
	return snap
}

func resolveUpstreamIPv4(ctx context.Context, host string) (netip.Addr, error) {
	trimmed := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		unmapped := addr.Unmap()
		if !unmapped.Is4() {
			return netip.Addr{}, fmt.Errorf("only IPv4 Hop 2 endpoints are currently supported (%s)", host)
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

func newWGLogger(logs *LogBuffer, component string) *device.Logger {
	return &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			if logs != nil {
				logs.Warn(component, format, args...)
			}
		},
	}
}

// encodeDeviceConfigUAPI serializes a wgnt.DeviceConfig into standard WireGuard UAPI text.
func encodeDeviceConfigUAPI(cfg wgnt.DeviceConfig) string {
	var sb strings.Builder
	if !cfg.PrivateKey.IsZero() {
		sb.WriteString("private_key=")
		sb.WriteString(hex.EncodeToString(cfg.PrivateKey[:]))
		sb.WriteByte('\n')
	}
	if cfg.ListenPort > 0 {
		sb.WriteString("listen_port=")
		sb.WriteString(strconv.Itoa(int(cfg.ListenPort)))
		sb.WriteByte('\n')
	}
	sb.WriteString("replace_peers=true\n")
	for _, p := range cfg.Peers {
		sb.WriteString("public_key=")
		sb.WriteString(hex.EncodeToString(p.PublicKey[:]))
		sb.WriteByte('\n')
		if !p.PresharedKey.IsZero() {
			sb.WriteString("preshared_key=")
			sb.WriteString(hex.EncodeToString(p.PresharedKey[:]))
			sb.WriteByte('\n')
		}
		if p.Endpoint != nil && p.Endpoint.IsValid() {
			sb.WriteString("endpoint=")
			sb.WriteString(p.Endpoint.String())
			sb.WriteByte('\n')
		}
		if p.PersistentKeepalive > 0 {
			sb.WriteString("persistent_keepalive_interval=")
			sb.WriteString(strconv.Itoa(int(p.PersistentKeepalive)))
			sb.WriteByte('\n')
		}
		sb.WriteString("replace_allowed_ips=true\n")
		for _, aip := range p.AllowedIPs {
			sb.WriteString("allowed_ip=")
			sb.WriteString(aip.Masked().String())
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

// parseDeviceStatusUAPI parses wireguard-go IpcGet() output into wgnt.DeviceStatus.
func parseDeviceStatusUAPI(raw string) wgnt.DeviceStatus {
	var st wgnt.DeviceStatus
	var cur *wgnt.PeerStatus
	var hsSec, hsNsec int64

	flushPeer := func() {
		if cur == nil {
			return
		}
		if hsSec > 0 {
			cur.HasHandshake = true
			cur.LastHandshake = time.Unix(hsSec, hsNsec).UTC()
		}
		st.Peers = append(st.Peers, *cur)
		cur = nil
		hsSec = 0
		hsNsec = 0
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "private_key":
			if key, err := parseKeyHex(v); err == nil && !key.IsZero() {
				if pub, pErr := key.PublicKey(); pErr == nil {
					st.PublicKey = pub
				}
			}
		case "listen_port":
			if p, err := strconv.ParseUint(v, 10, 16); err == nil {
				st.ListenPort = uint16(p)
			}
		case "public_key":
			flushPeer()
			if key, err := parseKeyHex(v); err == nil {
				cur = &wgnt.PeerStatus{PublicKey: key}
			}
		case "preshared_key":
			if cur != nil {
				if key, err := parseKeyHex(v); err == nil && !key.IsZero() {
					cur.HasPresharedKey = true
				}
			}
		case "endpoint":
			if cur != nil {
				if ap, err := netip.ParseAddrPort(v); err == nil {
					cur.HasEndpoint = true
					cur.Endpoint = ap
				}
			}
		case "persistent_keepalive_interval":
			if cur != nil {
				if ka, err := strconv.ParseUint(v, 10, 16); err == nil {
					cur.PersistentKeepalive = uint16(ka)
				}
			}
		case "rx_bytes":
			if cur != nil {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					cur.RxBytes = n
				}
			}
		case "tx_bytes":
			if cur != nil {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					cur.TxBytes = n
				}
			}
		case "last_handshake_time_sec":
			if cur != nil {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
					hsSec = sec
				}
			}
		case "last_handshake_time_nsec":
			if cur != nil {
				if nsec, err := strconv.ParseInt(v, 10, 64); err == nil {
					hsNsec = nsec
				}
			}
		case "allowed_ip":
			if cur != nil {
				if pfx, err := netip.ParsePrefix(v); err == nil {
					cur.AllowedIPs = append(cur.AllowedIPs, pfx)
				}
			}
		}
	}
	flushPeer()
	return st
}

func parseKeyHex(s string) (proto.Key, error) {
	var k proto.Key
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, errors.New("invalid hex key")
	}
	copy(k[:], b)
	return k, nil
}

// memTunDevice is a zero-syscall in-memory tun.Device bridging wireguard-go devices directly in Go.
type memTunDevice struct {
	name      string
	mtuMu     sync.RWMutex
	mtu       int
	inCh      chan []byte
	events    chan tun.Event
	closeCh   chan struct{}
	closeOnce sync.Once
	onWrite   func(pkt []byte)
}

func newMemTunDevice(name string, mtu int, onWrite func(pkt []byte)) *memTunDevice {
	events := make(chan tun.Event, 4)
	events <- tun.EventUp
	return &memTunDevice{
		name:    name,
		mtu:     mtu,
		inCh:    make(chan []byte, chainTunQueueSize),
		events:  events,
		closeCh: make(chan struct{}),
		onWrite: onWrite,
	}
}

func (m *memTunDevice) Enqueue(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-m.closeCh:
		return
	default:
	}
	select {
	case m.inCh <- cp:
	case <-m.closeCh:
	default:
		// Drop under extreme backpressure instead of deadlocking wireguard-go workers.
	}
}

func (m *memTunDevice) SetMTU(mtu int) {
	m.mtuMu.Lock()
	m.mtu = mtu
	m.mtuMu.Unlock()
	select {
	case <-m.closeCh:
	case m.events <- tun.EventMTUUpdate:
	default:
	}
}

func (m *memTunDevice) File() *os.File { return nil }

func (m *memTunDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	var first []byte
	select {
	case <-m.closeCh:
		return 0, os.ErrClosed
	case first = <-m.inCh:
	}

	count := 0
	writeOne := func(pkt []byte) {
		if offset >= len(bufs[count]) {
			return
		}
		n := copy(bufs[count][offset:], pkt)
		sizes[count] = n
		count++
	}
	writeOne(first)

	// Drain any immediately available packets up to batch limit for high throughput.
	for count < len(bufs) {
		select {
		case pkt := <-m.inCh:
			writeOne(pkt)
		default:
			return count, nil
		}
	}
	return count, nil
}

func (m *memTunDevice) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-m.closeCh:
		return 0, os.ErrClosed
	default:
	}
	written := 0
	for _, buf := range bufs {
		if offset >= len(buf) {
			continue
		}
		if m.onWrite != nil {
			m.onWrite(buf[offset:])
		}
		written++
	}
	return written, nil
}

func (m *memTunDevice) MTU() (int, error) {
	m.mtuMu.RLock()
	defer m.mtuMu.RUnlock()
	return m.mtu, nil
}

func (m *memTunDevice) Name() (string, error) {
	return m.name, nil
}

func (m *memTunDevice) Events() <-chan tun.Event {
	return m.events
}

func (m *memTunDevice) Close() error {
	m.closeOnce.Do(func() {
		close(m.closeCh)
		close(m.events)
	})
	return nil
}

func (m *memTunDevice) BatchSize() int {
	return chainTunBatchSize
}
