//go:build !windows

package client

func newPlatformClientTunnel(_ *LogBuffer) ClientTunnelBackend {
	return NewMemoryClientTunnel()
}
