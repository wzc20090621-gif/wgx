//go:build windows

package client

func newPlatformClientTunnel(logs *LogBuffer) ClientTunnelBackend {
	return NewWindowsClientTunnel(logs)
}
