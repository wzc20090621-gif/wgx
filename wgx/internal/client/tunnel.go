package client

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/route"
	"wgx/pkg/wgnt"
)

// Phase1Params contains the minimal credentials and subnet settings needed to bring up the
// WireGuard interface in Safe Connect Phase 1 (VPN subnet route only).
type Phase1Params struct {
	InterfaceName   string
	ClientIP        netip.Prefix
	VPNSubnet       netip.Prefix
	EndpointIP      netip.Addr
	EndpointPort    uint16
	PinnedBypassIPs []netip.Addr
	PrivateKey      proto.Key
	ServerPublicKey proto.Key
	PresharedKey    proto.Key
	Keepalive       uint16
	MTU             uint32
}

// ClientTunnelBackend abstracts the client WireGuard adapter + route/WFP layer so automated
// tests can validate Safe Connect and split routing without creating real OS adapters.
type ClientTunnelBackend interface {
	StartPhase1(params Phase1Params) error
	ApplyPhase2Routes(routes []netip.Prefix, dns []netip.Addr, killSwitch bool) error
	RevertToPhase1(vpnSubnet netip.Prefix) error
	UpdateEndpoint(pubKey proto.Key, ep netip.AddrPort, keepalive uint16, pulse bool) error
	PulseHandshake(pubKey proto.Key, keepalive uint16) error
	AddDynamicRoute(ip netip.Addr, viaTunnel bool, ttl time.Duration) error
	Status() (wgnt.DeviceStatus, error)
	PhysicalGatewaySummary() route.GatewaySnapshot
	LocalTunnelIP() netip.Addr
	EmergencyResetRoutes() error
	Close() error
}

// MemoryClientTunnel is a deterministic in-memory ClientTunnelBackend for unit tests and --no-tunnel mode.
type MemoryClientTunnel struct {
	mu                  sync.RWMutex
	params              Phase1Params
	phase1Active        bool
	phase2Active        bool
	closed              bool
	appliedRoutes       []netip.Prefix
	appliedDNS          []netip.Addr
	killSwitchActive    bool
	endpoint            netip.AddrPort
	keepalive           uint16
	lastHandshake       time.Time
	hasHandshake        bool
	rxBytes             uint64
	txBytes             uint64
	dynamicTunnelRoutes map[netip.Addr]time.Time
	dynamicDirectRoutes map[netip.Addr]time.Time
	pulseCount          int
	emergencyResetCount int
	gatewaySnap         route.GatewaySnapshot
}

// NewMemoryClientTunnel returns a fresh MemoryClientTunnel.
func NewMemoryClientTunnel() *MemoryClientTunnel {
	return &MemoryClientTunnel{
		dynamicTunnelRoutes: make(map[netip.Addr]time.Time),
		dynamicDirectRoutes: make(map[netip.Addr]time.Time),
		gatewaySnap: route.GatewaySnapshot{
			Found:         true,
			InterfaceName: "Mock-Ethernet",
			Gateway:       netip.MustParseAddr("192.168.1.1"),
			LocalIP:       netip.MustParseAddr("192.168.1.100"),
			MTU:           1500,
			UpdatedAt:     time.Now().UTC(),
		},
	}
}

func (m *MemoryClientTunnel) StartPhase1(params Phase1Params) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("mock tunnel is closed")
	}
	m.params = params
	m.phase1Active = true
	m.phase2Active = false
	m.killSwitchActive = false
	m.appliedRoutes = []netip.Prefix{params.VPNSubnet.Masked()}
	m.appliedDNS = nil
	if params.EndpointIP.IsValid() && params.EndpointPort > 0 {
		m.endpoint = netip.AddrPortFrom(params.EndpointIP, params.EndpointPort)
	}
	m.keepalive = params.Keepalive
	m.pulseCount++
	return nil
}

func (m *MemoryClientTunnel) ApplyPhase2Routes(routes []netip.Prefix, dns []netip.Addr, killSwitch bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.phase1Active {
		return errors.New("phase1 not started")
	}
	m.phase2Active = true
	m.appliedRoutes = append([]netip.Prefix(nil), routes...)
	m.appliedDNS = append([]netip.Addr(nil), dns...)
	m.killSwitchActive = killSwitch
	return nil
}

func (m *MemoryClientTunnel) RevertToPhase1(vpnSubnet netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.phase2Active = false
	m.killSwitchActive = false
	m.appliedDNS = nil
	m.appliedRoutes = []netip.Prefix{vpnSubnet.Masked()}
	clear(m.dynamicTunnelRoutes)
	return nil
}

func (m *MemoryClientTunnel) UpdateEndpoint(_ proto.Key, ep netip.AddrPort, keepalive uint16, pulse bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endpoint = ep
	if keepalive > 0 {
		m.keepalive = keepalive
	}
	if pulse {
		m.pulseCount++
	}
	return nil
}

func (m *MemoryClientTunnel) PulseHandshake(_ proto.Key, _ uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pulseCount++
	return nil
}

func (m *MemoryClientTunnel) AddDynamicRoute(ip netip.Addr, viaTunnel bool, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp := time.Now().Add(ttl)
	if viaTunnel {
		m.dynamicTunnelRoutes[ip.Unmap()] = exp
	} else {
		m.dynamicDirectRoutes[ip.Unmap()] = exp
	}
	return nil
}

func (m *MemoryClientTunnel) Status() (wgnt.DeviceStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pub, _ := m.params.PrivateKey.PublicKey()
	return wgnt.DeviceStatus{
		PublicKey: pub,
		Peers: []wgnt.PeerStatus{{
			PublicKey:           m.params.ServerPublicKey,
			HasPresharedKey:     !m.params.PresharedKey.IsZero(),
			HasEndpoint:         m.endpoint.IsValid(),
			Endpoint:            m.endpoint,
			PersistentKeepalive: m.keepalive,
			HasHandshake:        m.hasHandshake,
			LastHandshake:       m.lastHandshake,
			RxBytes:             m.rxBytes,
			TxBytes:             m.txBytes,
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}, nil
}

func (m *MemoryClientTunnel) PhysicalGatewaySummary() route.GatewaySnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.gatewaySnap
}

func (m *MemoryClientTunnel) LocalTunnelIP() netip.Addr {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.params.ClientIP.Addr()
}

func (m *MemoryClientTunnel) EmergencyResetRoutes() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.phase1Active = false
	m.phase2Active = false
	m.killSwitchActive = false
	m.appliedRoutes = nil
	m.appliedDNS = nil
	clear(m.dynamicTunnelRoutes)
	clear(m.dynamicDirectRoutes)
	m.emergencyResetCount++
	return nil
}

func (m *MemoryClientTunnel) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.phase1Active = false
	m.phase2Active = false
	m.killSwitchActive = false
	return nil
}

// Test inspection helpers on MemoryClientTunnel:

func (m *MemoryClientTunnel) SimulateHandshake(t time.Time, rx, tx uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hasHandshake = true
	m.lastHandshake = t
	m.rxBytes = rx
	m.txBytes = tx
}

func (m *MemoryClientTunnel) SnapshotState() (phase1, phase2, killSwitch bool, routes []netip.Prefix, ep netip.AddrPort, resets int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.phase1Active, m.phase2Active, m.killSwitchActive, append([]netip.Prefix(nil), m.appliedRoutes...), m.endpoint, m.emergencyResetCount
}
