//go:build windows

package server

import (
	"net/netip"

	"wgx/pkg/wgnt"
)

func openWindowsTunnelOrFallback(st ServerState, srvAddr netip.Prefix, devCfg wgnt.DeviceConfig, logs *LogBuffer) (TunnelBackend, error) {
	return NewWindowsTunnelBackend(st.InterfaceName, srvAddr, st.MTU, devCfg, logs)
}

func newPlatformNetNatManager(logs *LogBuffer) NetNatManager {
	return NewWindowsNetNatManager(logs)
}

func syncFirewallIfSupported(portStart, portEnd uint16, rvListenAddr string, logs *LogBuffer) {
	EnsureFirewallRules(portStart, portEnd, rvListenAddr, logs)
}
