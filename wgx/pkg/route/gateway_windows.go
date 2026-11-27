//go:build windows

package route

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	minTunnelIPv4MTU    uint32 = 576
	wireGuardOverhead   uint32 = 80
	reaperCheckInterval        = 15 * time.Second
)

// FindPhysicalGateway finds the active non-tunnel IPv4 default gateway with the lowest combined metric.
func FindPhysicalGateway(tunnelLUID winipcfg.LUID) (GatewaySnapshot, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return GatewaySnapshot{}, fmt.Errorf("read IPv4 route table: %w", err)
	}

	var (
		bestLUID   winipcfg.LUID
		bestHop    netip.Addr
		bestMetric uint64 = ^uint64(0)
		found      bool
	)

	for i := range routes {
		row := &routes[i]
		if row.InterfaceLUID == tunnelLUID {
			continue
		}
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		hop := row.NextHop.Addr()
		if !hop.IsValid() || hop.IsUnspecified() || !hop.Is4() {
			continue
		}
		ifRow, err := row.InterfaceLUID.Interface()
		if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ipIf, err := row.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		combined := uint64(row.Metric) + uint64(ipIf.Metric)
		if !found || combined < bestMetric {
			found = true
			bestLUID = row.InterfaceLUID
			bestHop = hop
			bestMetric = combined
		}
	}

	if !found {
		return GatewaySnapshot{Found: false, UpdatedAt: time.Now().UTC()}, nil
	}

	snap := GatewaySnapshot{
		Found:         true,
		InterfaceLUID: uint64(bestLUID),
		Gateway:       bestHop,
		UpdatedAt:     time.Now().UTC(),
	}

	if ifRow, err := bestLUID.Interface(); err == nil && ifRow.MTU > 0 {
		snap.MTU = ifRow.MTU
	}
	if addrs, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault); err == nil {
		for _, a := range addrs {
			if a.LUID != bestLUID {
				continue
			}
			snap.InterfaceName = a.FriendlyName()
			if snap.MTU == 0 && a.MTU > 0 {
				snap.MTU = a.MTU
			}
			for ua := a.FirstUnicastAddress; ua != nil; ua = ua.Next {
				if ip, ok := netip.AddrFromSlice(ua.Address.IP()); ok && ip.Is4() && !ip.IsLoopback() {
					snap.LocalIP = ip
					break
				}
			}
			break
		}
	}
	return snap, nil
}

type installedBypassRoute struct {
	luid    winipcfg.LUID
	gateway netip.Addr
	prefix  netip.Prefix
}

// PhysicalRouteWatcher tracks changes to Windows' active physical default gateway and keeps pinned
// and TTL-expiring /32 bypass routes aligned across Wi-Fi / hotspot / Ethernet switches.
type PhysicalRouteWatcher struct {
	tunnelLUID winipcfg.LUID
	onLog      func(level, msg string)

	mu          sync.Mutex
	closed      bool
	snap        GatewaySnapshot
	lastMTU     uint32
	pinned      map[netip.Addr]bool
	dynamic     map[netip.Addr]time.Time
	installed   map[netip.Addr]installedBypassRoute
	callbacks   []winipcfg.ChangeCallback
	stopCh      chan struct{}
	reaperDone  chan struct{}
}

// NewPhysicalRouteWatcher starts monitoring default gateway changes and installs pinned /32 bypass routes.
func NewPhysicalRouteWatcher(tunnelLUID winipcfg.LUID, pinnedIPs []netip.Addr, onLog func(level, msg string)) (*PhysicalRouteWatcher, error) {
	w := &PhysicalRouteWatcher{
		tunnelLUID: tunnelLUID,
		onLog:      onLog,
		pinned:     make(map[netip.Addr]bool),
		dynamic:    make(map[netip.Addr]time.Time),
		installed:  make(map[netip.Addr]installedBypassRoute),
		stopCh:     make(chan struct{}),
		reaperDone: make(chan struct{}),
	}
	for _, ip := range pinnedIPs {
		unmapped := ip.Unmap()
		if unmapped.IsValid() && unmapped.Is4() {
			w.pinned[unmapped] = true
		}
	}

	if err := w.reconcile(); err != nil {
		w.logf("WARN", "initial physical gateway sync failed: %v", err)
	}

	cbr, err := winipcfg.RegisterRouteChangeCallback(func(_ winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) {
		if row == nil || row.DestinationPrefix.PrefixLength == 0 {
			_ = w.reconcile()
		}
	})
	if err != nil {
		w.removeAllInstalledLocked()
		return nil, fmt.Errorf("register route change callback: %w", err)
	}

	cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(nt winipcfg.MibNotificationType, _ *winipcfg.MibIPInterfaceRow) {
		if nt == winipcfg.MibParameterNotification {
			_ = w.reconcile()
		}
	})
	if err != nil {
		_ = cbr.Unregister()
		w.removeAllInstalledLocked()
		return nil, fmt.Errorf("register interface change callback: %w", err)
	}

	w.mu.Lock()
	w.callbacks = []winipcfg.ChangeCallback{cbr, cbi}
	w.mu.Unlock()

	go w.reapLoop()
	return w, nil
}

// SetPinnedIPs replaces the permanent /32 bypass IP set and reconciles routes immediately.
func (w *PhysicalRouteWatcher) SetPinnedIPs(ips []netip.Addr) error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errors.New("watcher is closed")
	}
	w.pinned = make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		unmapped := ip.Unmap()
		if unmapped.IsValid() && unmapped.Is4() {
			w.pinned[unmapped] = true
		}
	}
	w.mu.Unlock()
	return w.reconcile()
}

// AddDynamicBypassIP installs or extends a temporary /32 bypass route via the current physical gateway.
func (w *PhysicalRouteWatcher) AddDynamicBypassIP(ip netip.Addr, ttl time.Duration) error {
	unmapped := ip.Unmap()
	if !unmapped.IsValid() || !unmapped.Is4() {
		return nil
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errors.New("watcher is closed")
	}
	w.dynamic[unmapped] = time.Now().Add(ttl)
	w.mu.Unlock()
	return w.reconcile()
}

// Snapshot returns the most recently observed physical default gateway.
func (w *PhysicalRouteWatcher) Snapshot() GatewaySnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.snap
}

// Close unregisters Windows network callbacks and removes every /32 bypass route added by this watcher.
func (w *PhysicalRouteWatcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	cbs := append([]winipcfg.ChangeCallback(nil), w.callbacks...)
	w.callbacks = nil
	close(w.stopCh)
	w.mu.Unlock()

	<-w.reaperDone
	for _, cb := range cbs {
		_ = cb.Unregister()
	}

	w.mu.Lock()
	w.removeAllInstalledLocked()
	w.mu.Unlock()
	return nil
}

func (w *PhysicalRouteWatcher) reapLoop() {
	defer close(w.reaperDone)
	ticker := time.NewTicker(reaperCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			_ = w.reconcile()
		}
	}
}

func (w *PhysicalRouteWatcher) reconcile() error {
	snap, err := FindPhysicalGateway(w.tunnelLUID)
	if err != nil {
		return err
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}

	prevSnap := w.snap
	w.snap = snap

	now := time.Now()
	desired := make(map[netip.Addr]bool, len(w.pinned)+len(w.dynamic))
	for ip := range w.pinned {
		desired[ip] = true
	}
	for ip, exp := range w.dynamic {
		if exp.After(now) {
			desired[ip] = true
		} else {
			delete(w.dynamic, ip)
		}
	}

	gwChanged := prevSnap.Found != snap.Found ||
		prevSnap.InterfaceLUID != snap.InterfaceLUID ||
		prevSnap.Gateway != snap.Gateway
	if gwChanged && snap.Found {
		w.logf("INFO", "physical default gateway active: %s (%s, local=%s, mtu=%d)",
			snap.Gateway, snap.InterfaceName, snap.LocalIP, snap.MTU)
	}

	// Remove stale or gateway-mismatched routes first.
	for ip, inst := range w.installed {
		if !desired[ip] || !snap.Found ||
			inst.luid != winipcfg.LUID(snap.InterfaceLUID) ||
			inst.gateway != snap.Gateway {
			_ = inst.luid.DeleteRoute(inst.prefix, inst.gateway)
			delete(w.installed, ip)
		}
	}

	if snap.Found {
		targetLUID := winipcfg.LUID(snap.InterfaceLUID)
		for ip := range desired {
			if _, ok := w.installed[ip]; ok {
				continue
			}
			prefix := netip.PrefixFrom(ip, 32)
			if addErr := targetLUID.AddRoute(prefix, snap.Gateway, 0); addErr != nil && !errors.Is(addErr, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				w.logf("WARN", "add /32 bypass route %s via %s failed: %v", prefix, snap.Gateway, addErr)
				continue
			}
			w.installed[ip] = installedBypassRoute{
				luid:    targetLUID,
				gateway: snap.Gateway,
				prefix:  prefix,
			}
		}

		if snap.MTU > 0 && snap.MTU != w.lastMTU && w.tunnelLUID != 0 {
			if ipIf, ipErr := w.tunnelLUID.IPInterface(windows.AF_INET); ipErr == nil {
				targetMTU := minTunnelIPv4MTU
				if snap.MTU > wireGuardOverhead+minTunnelIPv4MTU {
					targetMTU = snap.MTU - wireGuardOverhead
				}
				ipIf.NLMTU = targetMTU
				if setErr := ipIf.Set(); setErr == nil {
					w.lastMTU = snap.MTU
				}
			}
		}
	}

	return nil
}

func (w *PhysicalRouteWatcher) removeAllInstalledLocked() {
	for ip, inst := range w.installed {
		_ = inst.luid.DeleteRoute(inst.prefix, inst.gateway)
		delete(w.installed, ip)
	}
}

func (w *PhysicalRouteWatcher) logf(level, format string, args ...any) {
	if w.onLog != nil {
		w.onLog(level, fmt.Sprintf(format, args...))
	}
}
