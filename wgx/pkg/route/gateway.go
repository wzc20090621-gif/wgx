package route

import (
	"net/netip"
	"time"
)

// RouteTarget identifies whether matched traffic should go via the VPN tunnel or direct physical network.
type RouteTarget string

const (
	RouteTargetTunnel RouteTarget = "tunnel"
	RouteTargetDirect RouteTarget = "direct"
)

// GatewaySnapshot describes the currently active Windows physical default-route interface and gateway.
type GatewaySnapshot struct {
	Found         bool       `json:"found"`
	InterfaceLUID uint64     `json:"interfaceLuid,omitempty"`
	InterfaceName string     `json:"interfaceName,omitempty"`
	Gateway       netip.Addr `json:"gateway,omitempty"`
	LocalIP       netip.Addr `json:"localIp,omitempty"`
	MTU           uint32     `json:"mtu,omitempty"`
	UpdatedAt     time.Time  `json:"updatedAt,omitempty"`
}
