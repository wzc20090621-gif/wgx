package wgnt

import (
	"net/netip"
	"time"

	"wgx/pkg/proto"
)

// DeviceConfig describes a full WireGuard interface and peer configuration.
type DeviceConfig struct {
	PrivateKey proto.Key
	ListenPort uint16
	Peers      []PeerConfig
}

// PeerConfig describes one WireGuard peer.
type PeerConfig struct {
	PublicKey           proto.Key
	PresharedKey        proto.Key
	Endpoint            *netip.AddrPort
	PersistentKeepalive uint16
	AllowedIPs          []netip.Prefix
}

// DeviceStatus is a Go-friendly snapshot of a live WireGuard device's runtime configuration.
type DeviceStatus struct {
	ListenPort uint16
	PublicKey  proto.Key
	Peers      []PeerStatus
}

// PeerStatus holds runtime statistics and state for a single WireGuard peer.
type PeerStatus struct {
	PublicKey           proto.Key
	HasPresharedKey     bool
	HasEndpoint         bool
	Endpoint            netip.AddrPort
	PersistentKeepalive uint16
	TxBytes             uint64
	RxBytes             uint64
	LastHandshake       time.Time
	HasHandshake        bool
	AllowedIPs          []netip.Prefix
}
