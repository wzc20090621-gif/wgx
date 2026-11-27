//go:build !windows

package server

import (
	"errors"
	"net/netip"

	"wgx/pkg/wgnt"
)

func openWindowsTunnelOrFallback(_ ServerState, _ netip.Prefix, _ wgnt.DeviceConfig, _ *LogBuffer) (TunnelBackend, error) {
	return nil, errors.New("WireGuardNT kernel backend is only supported on Windows")
}

func newPlatformNetNatManager(_ *LogBuffer) NetNatManager {
	return &NoopNetNatManager{}
}

func syncFirewallIfSupported(_ uint16, _ uint16, _ string, _ *LogBuffer) {}
