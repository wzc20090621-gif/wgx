package server

import (
	"fmt"
	"net"
	"net/netip"

	"wgx/pkg/obfs"
	"wgx/pkg/wgnt"
)

// TransportStatusSnapshot summarizes live server anti-DPI transport state for the Web UI.
type TransportStatusSnapshot struct {
	ObfsEnabled          bool            `json:"obfsEnabled"`
	AllowLegacyRaw       bool            `json:"allowLegacyRaw"`
	TLSBridgeEnabled     bool            `json:"tlsBridgeEnabled"`
	ObfsJunk             int             `json:"obfsJunk"`
	ObfsPad              int             `json:"obfsPad"`
	RelayActive          bool            `json:"relayActive"`
	Relay                obfs.RelayStats `json:"relay"`
	TLSBridgeActiveCount int             `json:"tlsBridgeActiveCount"`
}

// RelayTunnelBackend wraps a local WireGuard TunnelBackend (running on an internal UDP port)
// behind an in-process DualModeUDPRelay on the public rotating UDP port so that:
//   - v1.3.0+ obfuscated clients (WGX-OBFS-v1) traverse DPI cleanly;
//   - legacy v1.0-v1.2 un-obfuscated clients continue working on the exact same port when AllowLegacyRaw=true;
//   - UDP port rotation only rebinds the public relay socket without restarting WireGuardNT or disrupting :443 TLS sessions.
type RelayTunnelBackend struct {
	inner        TunnelBackend
	relay        *obfs.DualModeUDPRelay
	internalPort uint16
}

// NewRelayTunnelBackend creates a RelayTunnelBackend fronting inner (which must already listen on internalPort).
func NewRelayTunnelBackend(inner TunnelBackend, internalPort uint16, cfg obfs.RelayConfig) (*RelayTunnelBackend, error) {
	cfg.TargetAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(internalPort)}
	relay, err := obfs.NewDualModeUDPRelay(cfg)
	if err != nil {
		return nil, err
	}
	return &RelayTunnelBackend{
		inner:        inner,
		relay:        relay,
		internalPort: internalPort,
	}, nil
}

// Inner returns the wrapped WireGuard backend (WindowsTunnelBackend or ChainedTunnelBackend).
func (b *RelayTunnelBackend) Inner() TunnelBackend {
	return b.inner
}

// InternalUDPAddr returns 127.0.0.1:<internalPort> where the inner WireGuard backend listens.
func (b *RelayTunnelBackend) InternalUDPAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(b.internalPort)}
}

// ApplyConfig forwards peer updates to the inner WireGuard backend while keeping its listen port pinned to internalPort.
func (b *RelayTunnelBackend) ApplyConfig(cfg wgnt.DeviceConfig) error {
	cfg.ListenPort = b.internalPort
	return b.inner.ApplyConfig(cfg)
}

// UpdateListenPort hot-rebinds the public DualModeUDPRelay socket without restarting the inner WireGuard adapter.
func (b *RelayTunnelBackend) UpdateListenPort(port uint16) error {
	return b.relay.Rebind(port)
}

// UpdateObfsPolicy hot-updates the obfuscation codec and legacy raw-mode compatibility without dropping clients.
func (b *RelayTunnelBackend) UpdateObfsPolicy(codec *obfs.Codec, allowLegacyRaw bool) error {
	return b.relay.UpdatePolicy(codec, allowLegacyRaw)
}

// RelayStats returns live dual-mode UDP relay session and packet counters.
func (b *RelayTunnelBackend) RelayStats() obfs.RelayStats {
	return b.relay.Stats()
}

// LookupByLocalPort resolves a loopback peer endpoint port back to the client's real public address & mode.
func (b *RelayTunnelBackend) LookupByLocalPort(localPort uint16) (obfs.PeerSessionInfo, bool) {
	return b.relay.LookupByLocalPort(localPort)
}

// Status returns inner WireGuard peer telemetry with ListenPort mapped to the public relay port
// and loopback peer endpoints resolved back to real remote client addresses when known.
func (b *RelayTunnelBackend) Status() (wgnt.DeviceStatus, error) {
	dev, err := b.inner.Status()
	if err != nil {
		return wgnt.DeviceStatus{}, err
	}
	dev.ListenPort = b.relay.ListenPort()
	for i := range dev.Peers {
		ps := &dev.Peers[i]
		if ps.HasEndpoint && ps.Endpoint.Addr().IsLoopback() {
			if info, ok := b.relay.LookupByLocalPort(ps.Endpoint.Port()); ok && info.RemoteAddr.IsValid() {
				ps.Endpoint = info.RemoteAddr
			}
		}
	}
	return dev, nil
}

// Close shuts down the public UDP relay and the inner WireGuard backend.
func (b *RelayTunnelBackend) Close() error {
	var firstErr error
	if b.relay != nil {
		if err := b.relay.Close(); err != nil {
			firstErr = err
		}
	}
	if b.inner != nil {
		if err := b.inner.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// pickFreeInternalUDPPort selects an unused local IPv4 UDP port outside [poolStart..poolEnd]
// so the inner WireGuard backend never collides with public rotating UDP ports.
func pickFreeInternalUDPPort(poolStart, poolEnd uint16) (uint16, error) {
	for attempt := 0; attempt < 32; attempt++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return 0, fmt.Errorf("probe free internal UDP port: %w", err)
		}
		p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
		_ = c.Close()
		if p > 0 && (p < poolStart || p > poolEnd) {
			return p, nil
		}
	}
	// Fallback: accept any ephemeral port returned by OS.
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, fmt.Errorf("probe fallback internal UDP port: %w", err)
	}
	p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	_ = c.Close()
	return p, nil
}

// unwrapChainedBackend extracts *ChainedTunnelBackend whether running directly or wrapped inside RelayTunnelBackend.
func unwrapChainedBackend(b TunnelBackend) *ChainedTunnelBackend {
	if b == nil {
		return nil
	}
	if ch, ok := b.(*ChainedTunnelBackend); ok {
		return ch
	}
	if rb, ok := b.(*RelayTunnelBackend); ok && rb != nil {
		if ch, ok := rb.Inner().(*ChainedTunnelBackend); ok {
			return ch
		}
	}
	return nil
}

// resolvePeerTransport inspects a WireGuard peer's live endpoint to classify it as obfs / raw / tls443.
func resolvePeerTransport(cur TunnelBackend, bridgeLookup func(uint16) (string, bool), rawEp netip.AddrPort) (displayEp string, transport string) {
	if !rawEp.IsValid() {
		return "", ""
	}
	if rawEp.Addr().IsLoopback() {
		if bridgeLookup != nil {
			if remote, ok := bridgeLookup(rawEp.Port()); ok {
				return remote, "tls443"
			}
		}
		if rb, ok := cur.(*RelayTunnelBackend); ok && rb != nil {
			if info, ok := rb.LookupByLocalPort(rawEp.Port()); ok {
				return info.RemoteAddr.String(), string(info.Mode)
			}
		}
		return rawEp.String(), "local"
	}
	// If wrapped by RelayTunnelBackend, Status() already translated relay loopback ports to real remote AddrPort.
	if rb, ok := cur.(*RelayTunnelBackend); ok && rb != nil {
		// Still report obfs/raw accurately by matching against active relay sessions? Checked via raw status in buildPeerViews.
		return rawEp.String(), "udp"
	}
	return rawEp.String(), "raw"
}
