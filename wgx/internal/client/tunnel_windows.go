//go:build windows

package client

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/firewall"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wgx/pkg/proto"
	"wgx/pkg/route"
	"wgx/pkg/wgnt"
)

const (
	defaultClientMTU     uint32 = 1420
	clientReapInterval          = 15 * time.Second
)

// WindowsClientTunnel drives a kernel-mode WireGuardNT client adapter together with
// PhysicalRouteWatcher (dynamic /32 bypass routes) and two-phase Safe Connect routing.
type WindowsClientTunnel struct {
	logs *LogBuffer

	mu            sync.Mutex
	adapter       *wgnt.Adapter
	watcher       *route.PhysicalRouteWatcher
	luid          winipcfg.LUID
	clientIP      netip.Addr
	dynamicRoutes map[netip.Addr]time.Time
	reapStopCh    chan struct{}
	reapDoneCh    chan struct{}
	closed        bool
}

// NewWindowsClientTunnel creates a WindowsClientTunnel backend.
func NewWindowsClientTunnel(logs *LogBuffer) *WindowsClientTunnel {
	return &WindowsClientTunnel{
		logs:          logs,
		dynamicRoutes: make(map[netip.Addr]time.Time),
	}
}

func (w *WindowsClientTunnel) StartPhase1(params Phase1Params) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errors.New("tunnel backend already closed")
	}
	w.mu.Unlock()

	guid := deterministicClientGUID("wgx-client:" + params.InterfaceName)
	adapter, err := wgnt.OpenOrCreateAdapter(params.InterfaceName, guid)
	if err != nil {
		return err
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = adapter.Close()
		}
	}()

	luid := adapter.LUID()
	var watcherLog func(string, string)
	if w.logs != nil {
		watcherLog = func(lvl, msg string) { w.logs.Logf(lvl, "gateway", "%s", msg) }
	}
	watcher, err := route.NewPhysicalRouteWatcher(luid, params.PinnedBypassIPs, watcherLog)
	if err != nil {
		return err
	}
	defer func() {
		if cleanup {
			_ = watcher.Close()
		}
	}()

	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{params.ClientIP}); err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			cleanupDisconnectedClientIP(params.ClientIP.Addr(), w.logs)
			err = luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{params.ClientIP})
		}
		if err != nil {
			return fmt.Errorf("set client adapter IP %s: %w", params.ClientIP, err)
		}
	}

	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return fmt.Errorf("query adapter IPInterface: %w", err)
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.UseAutomaticMetric = false
	ipif.Metric = 0
	targetMTU := defaultClientMTU
	if snap := watcher.Snapshot(); snap.Found && snap.MTU > 656 {
		targetMTU = snap.MTU - 80
	}
	if params.MTU > 0 && params.MTU < targetMTU {
		targetMTU = params.MTU
	}
	ipif.NLMTU = targetMTU
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("configure adapter IPInterface: %w", err)
	}

	// Phase 1 installs ONLY the VPN internal subnet route so Safe Connect leaves normal traffic untouched.
	phase1Routes := []*winipcfg.RouteData{{
		Destination: params.VPNSubnet.Masked(),
		NextHop:     netip.IPv4Unspecified(),
		Metric:      0,
	}}
	if err := replaceInterfaceIPv4Routes(luid, phase1Routes); err != nil {
		return fmt.Errorf("set Phase 1 route %s: %w", params.VPNSubnet, err)
	}

	ep := netip.AddrPortFrom(params.EndpointIP, params.EndpointPort)
	cfg := wgnt.DeviceConfig{
		PrivateKey: params.PrivateKey,
		Peers: []wgnt.PeerConfig{{
			PublicKey:           params.ServerPublicKey,
			PresharedKey:        params.PresharedKey,
			Endpoint:            &ep,
			PersistentKeepalive: params.Keepalive,
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}
	if err := adapter.ApplyConfig(cfg); err != nil {
		return fmt.Errorf("apply WireGuard config: %w", err)
	}
	if err := adapter.SetUp(); err != nil {
		return fmt.Errorf("bring up adapter %q: %w", params.InterfaceName, err)
	}
	if err := adapter.PulseHandshake(params.ServerPublicKey, params.Keepalive); err != nil && w.logs != nil {
		w.logs.Warn("tunnel", "initial handshake pulse failed: %v", err)
	}

	reapStop := make(chan struct{})
	reapDone := make(chan struct{})

	w.mu.Lock()
	w.adapter = adapter
	w.watcher = watcher
	w.luid = luid
	w.clientIP = params.ClientIP.Addr()
	w.reapStopCh = reapStop
	w.reapDoneCh = reapDone
	w.mu.Unlock()

	go w.reapDynamicTunnelRoutes(reapStop, reapDone)
	cleanup = false
	return nil
}

func (w *WindowsClientTunnel) ApplyPhase2Routes(routes []netip.Prefix, dns []netip.Addr, killSwitch bool) error {
	w.mu.Lock()
	luid := w.luid
	dynCopy := make([]netip.Addr, 0, len(w.dynamicRoutes))
	now := time.Now()
	for ip, exp := range w.dynamicRoutes {
		if exp.After(now) {
			dynCopy = append(dynCopy, ip)
		} else {
			delete(w.dynamicRoutes, ip)
		}
	}
	w.mu.Unlock()

	if luid == 0 {
		return errors.New("adapter is not active")
	}

	routeRows := make([]*winipcfg.RouteData, 0, len(routes)+len(dynCopy))
	seen := make(map[netip.Prefix]bool, len(routes)+len(dynCopy))
	for _, r := range routes {
		if !r.IsValid() || !r.Addr().Is4() {
			continue
		}
		m := r.Masked()
		if seen[m] {
			continue
		}
		seen[m] = true
		routeRows = append(routeRows, &winipcfg.RouteData{
			Destination: m,
			NextHop:     netip.IPv4Unspecified(),
			Metric:      0,
		})
	}
	for _, ip := range dynCopy {
		p := netip.PrefixFrom(ip, 32)
		if !seen[p] {
			seen[p] = true
			routeRows = append(routeRows, &winipcfg.RouteData{
				Destination: p,
				NextHop:     netip.IPv4Unspecified(),
				Metric:      0,
			})
		}
	}

	if err := replaceInterfaceIPv4Routes(luid, routeRows); err != nil {
		return fmt.Errorf("apply Phase 2 routes: %w", err)
	}
	if err := luid.SetDNS(windows.AF_INET, dns, nil); err != nil {
		return fmt.Errorf("set adapter DNS: %w", err)
	}

	firewall.DisableFirewall()
	if killSwitch {
		if err := firewall.EnableFirewall(uint64(luid), false, dns); err != nil {
			return fmt.Errorf("enable WFP kill switch: %w", err)
		}
	}
	return nil
}

func (w *WindowsClientTunnel) RevertToPhase1(vpnSubnet netip.Prefix) error {
	w.mu.Lock()
	luid := w.luid
	clear(w.dynamicRoutes)
	w.mu.Unlock()

	firewall.DisableFirewall()
	if luid == 0 {
		return nil
	}
	_ = luid.FlushDNS(windows.AF_INET)
	rows := []*winipcfg.RouteData{{
		Destination: vpnSubnet.Masked(),
		NextHop:     netip.IPv4Unspecified(),
		Metric:      0,
	}}
	return replaceInterfaceIPv4Routes(luid, rows)
}

func (w *WindowsClientTunnel) UpdateEndpoint(pubKey proto.Key, ep netip.AddrPort, keepalive uint16, pulse bool) error {
	w.mu.Lock()
	adapter := w.adapter
	w.mu.Unlock()
	if adapter == nil {
		return errors.New("adapter is not active")
	}
	return adapter.UpdatePeerEndpoint(pubKey, ep, keepalive, pulse)
}

func (w *WindowsClientTunnel) PulseHandshake(pubKey proto.Key, keepalive uint16) error {
	w.mu.Lock()
	adapter := w.adapter
	w.mu.Unlock()
	if adapter == nil {
		return errors.New("adapter is not active")
	}
	return adapter.PulseHandshake(pubKey, keepalive)
}

func (w *WindowsClientTunnel) AddDynamicRoute(ip netip.Addr, viaTunnel bool, ttl time.Duration) error {
	unmapped := ip.Unmap()
	if !unmapped.IsValid() || !unmapped.Is4() {
		return nil
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}

	w.mu.Lock()
	watcher := w.watcher
	luid := w.luid
	w.mu.Unlock()

	if !viaTunnel {
		if watcher == nil {
			return nil
		}
		return watcher.AddDynamicBypassIP(unmapped, ttl)
	}
	if luid == 0 {
		return nil
	}
	prefix := netip.PrefixFrom(unmapped, 32)
	if err := luid.AddRoute(prefix, netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	w.mu.Lock()
	w.dynamicRoutes[unmapped] = time.Now().Add(ttl)
	w.mu.Unlock()
	return nil
}

func (w *WindowsClientTunnel) Status() (wgnt.DeviceStatus, error) {
	w.mu.Lock()
	adapter := w.adapter
	w.mu.Unlock()
	if adapter == nil {
		return wgnt.DeviceStatus{}, errors.New("adapter is not active")
	}
	return adapter.Status()
}

func (w *WindowsClientTunnel) PhysicalGatewaySummary() route.GatewaySnapshot {
	w.mu.Lock()
	watcher := w.watcher
	w.mu.Unlock()
	if watcher != nil {
		return watcher.Snapshot()
	}
	snap, err := route.FindPhysicalGateway(0)
	if err != nil {
		return route.GatewaySnapshot{}
	}
	return snap
}

func (w *WindowsClientTunnel) LocalTunnelIP() netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.clientIP
}

func (w *WindowsClientTunnel) EmergencyResetRoutes() error {
	firewall.DisableFirewall()
	return w.Close()
}

func (w *WindowsClientTunnel) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	reapStop := w.reapStopCh
	reapDone := w.reapDoneCh
	watcher := w.watcher
	adapter := w.adapter
	luid := w.luid
	w.watcher = nil
	w.adapter = nil
	w.luid = 0
	clear(w.dynamicRoutes)
	w.mu.Unlock()

	firewall.DisableFirewall()
	if reapStop != nil {
		close(reapStop)
	}
	if reapDone != nil {
		<-reapDone
	}
	if watcher != nil {
		_ = watcher.Close()
	}
	if luid != 0 {
		_ = luid.FlushDNS(windows.AF_INET)
		_ = flushInterfaceIPv4Routes(luid)
	}
	if adapter != nil {
		return adapter.Close()
	}
	return nil
}

func (w *WindowsClientTunnel) reapDynamicTunnelRoutes(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(clientReapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			now := time.Now()
			w.mu.Lock()
			luid := w.luid
			var expired []netip.Addr
			for ip, exp := range w.dynamicRoutes {
				if !exp.After(now) {
					expired = append(expired, ip)
					delete(w.dynamicRoutes, ip)
				}
			}
			w.mu.Unlock()
			if luid != 0 {
				for _, ip := range expired {
					_ = luid.DeleteRoute(netip.PrefixFrom(ip, 32), netip.IPv4Unspecified())
				}
			}
		}
	}
}

func deterministicClientGUID(label string) *windows.GUID {
	sum := sha256.Sum256([]byte(label))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return &windows.GUID{
		Data1: binary.LittleEndian.Uint32(sum[0:4]),
		Data2: binary.LittleEndian.Uint16(sum[4:6]),
		Data3: binary.LittleEndian.Uint16(sum[6:8]),
		Data4: [8]byte{sum[8], sum[9], sum[10], sum[11], sum[12], sum[13], sum[14], sum[15]},
	}
}

func cleanupDisconnectedClientIP(target netip.Addr, logs *LogBuffer) {
	ifaces, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for addr := iface.FirstUnicastAddress; addr != nil; addr = addr.Next {
			if ip, ok := netip.AddrFromSlice(addr.Address.IP()); ok && ip == target {
				prefix := netip.PrefixFrom(ip, int(addr.OnLinkPrefixLength))
				if logs != nil {
					logs.Warn("tunnel", "cleaning stale address %s from disconnected adapter %q", prefix, iface.FriendlyName())
				}
				_ = iface.LUID.DeleteIPAddress(prefix)
			}
		}
	}
}

// flushInterfaceIPv4Routes removes all IPv4 routes owned by luid, ignoring ERROR_NOT_FOUND
// for Windows system-managed local/broadcast/multicast routes on a live adapter.
func flushInterfaceIPv4Routes(luid winipcfg.LUID) error {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	var lastErr error
	for i := range rows {
		if rows[i].InterfaceLUID != luid {
			continue
		}
		if err := rows[i].Delete(); err != nil {
			if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				continue
			}
			lastErr = err
		}
	}
	return lastErr
}

// replaceInterfaceIPv4Routes flushes existing IPv4 routes on luid and installs routes cleanly.
func replaceInterfaceIPv4Routes(luid winipcfg.LUID, routes []*winipcfg.RouteData) error {
	if err := flushInterfaceIPv4Routes(luid); err != nil {
		return fmt.Errorf("flush routes: %w", err)
	}
	for _, rd := range routes {
		if !rd.Destination.Addr().Is4() {
			continue
		}
		if err := luid.AddRoute(rd.Destination, rd.NextHop, rd.Metric); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("add route %s via %s metric %d: %w", rd.Destination, rd.NextHop, rd.Metric, err)
		}
	}
	return nil
}
