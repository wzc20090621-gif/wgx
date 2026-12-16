package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/wgnt"
)

// TunnelBackend abstracts the server WireGuard data plane so unit tests, --no-tunnel mode,
// direct WireGuardNT mode, and L3 chained dual-WGX mode share the same control plane.
type TunnelBackend interface {
	ApplyConfig(cfg wgnt.DeviceConfig) error
	UpdateListenPort(port uint16) error
	Status() (wgnt.DeviceStatus, error)
	Close() error
}

// SwitchableTunnelBackend delegates TunnelBackend calls to an active inner backend and
// supports atomic hot-swapping between Direct mode and Chained Dual-WGX mode without
// restarting the HTTPS rendezvous server or Web management UI.
type SwitchableTunnelBackend struct {
	mu    sync.RWMutex
	inner TunnelBackend
}

// NewSwitchableTunnelBackend wraps initial in a SwitchableTunnelBackend.
func NewSwitchableTunnelBackend(initial TunnelBackend) *SwitchableTunnelBackend {
	return &SwitchableTunnelBackend{inner: initial}
}

// Current returns the currently active inner TunnelBackend.
func (s *SwitchableTunnelBackend) Current() TunnelBackend {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner
}

// Replace atomically replaces the inner TunnelBackend and returns the previous backend.
func (s *SwitchableTunnelBackend) Replace(next TunnelBackend) TunnelBackend {
	s.mu.Lock()
	prev := s.inner
	s.inner = next
	s.mu.Unlock()
	return prev
}

func (s *SwitchableTunnelBackend) ApplyConfig(cfg wgnt.DeviceConfig) error {
	s.mu.RLock()
	inner := s.inner
	defer s.mu.RUnlock()
	if inner == nil {
		return errors.New("tunnel backend is switching or closed")
	}
	return inner.ApplyConfig(cfg)
}

func (s *SwitchableTunnelBackend) UpdateListenPort(port uint16) error {
	s.mu.RLock()
	inner := s.inner
	defer s.mu.RUnlock()
	if inner == nil {
		return errors.New("tunnel backend is switching or closed")
	}
	return inner.UpdateListenPort(port)
}

func (s *SwitchableTunnelBackend) Status() (wgnt.DeviceStatus, error) {
	s.mu.RLock()
	inner := s.inner
	defer s.mu.RUnlock()
	if inner == nil {
		return wgnt.DeviceStatus{}, errors.New("tunnel backend is switching or closed")
	}
	return inner.Status()
}

func (s *SwitchableTunnelBackend) Close() error {
	s.mu.Lock()
	inner := s.inner
	s.inner = nil
	s.mu.Unlock()
	if inner == nil {
		return nil
	}
	return inner.Close()
}

// PortChecker reports whether a candidate UDP port appears free to bind.
type PortChecker func(port uint16) bool

// DefaultUDPPortChecker tests whether UDP port can be bound on the wildcard address.
func DefaultUDPPortChecker(port uint16) bool {
	if port == 0 {
		return false
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// MemoryTunnelBackend is an in-memory TunnelBackend used in unit tests and --no-tunnel mode.
type MemoryTunnelBackend struct {
	mu             sync.RWMutex
	cfg            wgnt.DeviceConfig
	pubKey         proto.Key
	peerStats      map[proto.Key]wgnt.PeerStatus
	applyErr       error
	updatePortErr  error
	statusErr      error
	readbackPort   *uint16
	applyCount     int
	updateCount    int
	closed         bool
}

// NewMemoryTunnelBackend creates a MemoryTunnelBackend initialized with cfg.
func NewMemoryTunnelBackend(cfg wgnt.DeviceConfig) (*MemoryTunnelBackend, error) {
	b := &MemoryTunnelBackend{
		peerStats: make(map[proto.Key]wgnt.PeerStatus),
	}
	if err := b.ApplyConfig(cfg); err != nil {
		return nil, err
	}
	return b, nil
}

// ApplyConfig replaces the active device configuration in memory while preserving injected telemetry for matching peers.
func (b *MemoryTunnelBackend) ApplyConfig(cfg wgnt.DeviceConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.applyErr != nil {
		return b.applyErr
	}
	pub, err := cfg.PrivateKey.PublicKey()
	if err != nil && !cfg.PrivateKey.IsZero() {
		return err
	}

	copied := wgnt.DeviceConfig{
		PrivateKey: cfg.PrivateKey,
		ListenPort: cfg.ListenPort,
		Peers:      make([]wgnt.PeerConfig, len(cfg.Peers)),
	}
	for i, p := range cfg.Peers {
		var epCopy *netip.AddrPort
		if p.Endpoint != nil {
			v := *p.Endpoint
			epCopy = &v
		}
		copied.Peers[i] = wgnt.PeerConfig{
			PublicKey:           p.PublicKey,
			PresharedKey:        p.PresharedKey,
			Endpoint:            epCopy,
			PersistentKeepalive: p.PersistentKeepalive,
			AllowedIPs:          append([]netip.Prefix(nil), p.AllowedIPs...),
		}
	}

	b.cfg = copied
	b.pubKey = pub
	b.applyCount++
	return nil
}

// UpdateListenPort updates the mock listen port unless an error is injected.
func (b *MemoryTunnelBackend) UpdateListenPort(port uint16) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.updatePortErr != nil {
		return b.updatePortErr
	}
	b.cfg.ListenPort = port
	b.updateCount++
	return nil
}

// Status returns a snapshot of the mock WireGuard adapter configuration and peer handshake stats.
func (b *MemoryTunnelBackend) Status() (wgnt.DeviceStatus, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.statusErr != nil {
		return wgnt.DeviceStatus{}, b.statusErr
	}
	listenPort := b.cfg.ListenPort
	if b.readbackPort != nil {
		listenPort = *b.readbackPort
	}

	peers := make([]wgnt.PeerStatus, 0, len(b.cfg.Peers))
	for _, p := range b.cfg.Peers {
		ps := wgnt.PeerStatus{
			PublicKey:           p.PublicKey,
			HasPresharedKey:     !p.PresharedKey.IsZero(),
			PersistentKeepalive: p.PersistentKeepalive,
			AllowedIPs:          append([]netip.Prefix(nil), p.AllowedIPs...),
		}
		if p.Endpoint != nil && p.Endpoint.IsValid() {
			ps.HasEndpoint = true
			ps.Endpoint = *p.Endpoint
		}
		if injected, ok := b.peerStats[p.PublicKey]; ok {
			ps.HasHandshake = injected.HasHandshake
			ps.LastHandshake = injected.LastHandshake
			ps.RxBytes = injected.RxBytes
			ps.TxBytes = injected.TxBytes
			if injected.HasEndpoint {
				ps.HasEndpoint = true
				ps.Endpoint = injected.Endpoint
			}
		}
		peers = append(peers, ps)
	}

	return wgnt.DeviceStatus{
		ListenPort: listenPort,
		PublicKey:  b.pubKey,
		Peers:      peers,
	}, nil
}

// Close marks the mock backend as closed.
func (b *MemoryTunnelBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	return nil
}

// SetPeerHandshake injects synthetic handshake and byte-counter telemetry for tests.
func (b *MemoryTunnelBackend) SetPeerHandshake(pubKey proto.Key, lastHandshake time.Time, rx, tx uint64, ep netip.AddrPort) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.peerStats[pubKey] = wgnt.PeerStatus{
		PublicKey:     pubKey,
		HasHandshake:  !lastHandshake.IsZero(),
		LastHandshake: lastHandshake,
		RxBytes:       rx,
		TxBytes:       tx,
		HasEndpoint:   ep.IsValid(),
		Endpoint:      ep,
	}
}

// ClearPeerHandshake removes synthetic telemetry for pubKey.
func (b *MemoryTunnelBackend) ClearPeerHandshake(pubKey proto.Key) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.peerStats, pubKey)
}

// SetUpdatePortError configures UpdateListenPort to return err (or clears it if nil).
func (b *MemoryTunnelBackend) SetUpdatePortError(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updatePortErr = err
}

// SetReadbackPortOverride overrides the ListenPort returned by Status() (nil clears override).
func (b *MemoryTunnelBackend) SetReadbackPortOverride(port *uint16) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if port == nil {
		b.readbackPort = nil
		return
	}
	v := *port
	b.readbackPort = &v
}

// UpdateCounts returns (applyCount, updatePortCount) for test assertions.
func (b *MemoryTunnelBackend) UpdateCounts() (int, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.applyCount, b.updateCount
}

// NetNatStatus summarizes the host Windows NetNat state relative to wgx-server's VPN subnet.
type NetNatStatus struct {
	Supported      bool      `json:"supported"`
	Active         bool      `json:"active"`
	Conflict       bool      `json:"conflict"`
	Name           string    `json:"name"`
	Subnet         string    `json:"subnet"`
	ExistingName   string    `json:"existingName,omitempty"`
	ExistingPrefix string    `json:"existingPrefix,omitempty"`
	Message        string    `json:"message"`
	CheckedAt      time.Time `json:"checkedAt"`
}

// NetNatManager manages and inspects host NAT rules for the VPN subnet.
type NetNatManager interface {
	Ensure(natName, subnet string) NetNatStatus
	Status(natName, subnet string) NetNatStatus
}

// NoopNetNatManager implements NetNatManager for --no-tunnel mode and automated tests.
type NoopNetNatManager struct {
	mu     sync.RWMutex
	status *NetNatStatus
}

// Status returns a static diagnostic status without executing host PowerShell commands.
func (n *NoopNetNatManager) Status(natName, subnet string) NetNatStatus {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if n.status != nil {
		cp := *n.status
		cp.CheckedAt = time.Now().UTC()
		return cp
	}
	return NetNatStatus{
		Supported: false,
		Active:    false,
		Name:      natName,
		Subnet:    subnet,
		Message:   "NetNat disabled (--no-tunnel / test mode)",
		CheckedAt: time.Now().UTC(),
	}
}

// Ensure returns Status without touching the host OS.
func (n *NoopNetNatManager) Ensure(natName, subnet string) NetNatStatus {
	st := n.Status(natName, subnet)
	if st.Message == "" {
		st.Message = fmt.Sprintf("Noop NetNat ensured for %s", subnet)
	}
	return st
}
