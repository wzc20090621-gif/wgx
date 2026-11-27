//go:build windows

package server

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wgx/pkg/wgnt"
)

// WindowsTunnelBackend drives the kernel-mode WireGuardNT adapter on Windows.
type WindowsTunnelBackend struct {
	adapter *wgnt.Adapter
	ifName  string
}

// NewWindowsTunnelBackend opens or creates the WireGuardNT server adapter, configures its IPv4 address,
// enables IPv4 forwarding on the interface, applies cfg, and brings the adapter up.
func NewWindowsTunnelBackend(ifName string, serverAddr netip.Prefix, mtu uint32, cfg wgnt.DeviceConfig, logs *LogBuffer) (*WindowsTunnelBackend, error) {
	guid := deterministicGUID("wgx-server:" + ifName)
	adapter, err := wgnt.OpenOrCreateAdapter(ifName, guid)
	if err != nil {
		return nil, err
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = adapter.Close()
		}
	}()

	luid := adapter.LUID()
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{serverAddr}); err != nil {
		if err == windows.ERROR_OBJECT_ALREADY_EXISTS {
			cleanupDisconnectedIP(serverAddr.Addr(), logs)
			err = luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{serverAddr})
		}
		if err != nil {
			return nil, fmt.Errorf("set server adapter IP %s: %w", serverAddr, err)
		}
	}

	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("query IPInterface for %q: %w", ifName, err)
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.ForwardingEnabled = true
	if mtu > 0 {
		ipif.NLMTU = mtu
	}
	if err := ipif.Set(); err != nil {
		return nil, fmt.Errorf("configure IPInterface forwarding/MTU for %q: %w", ifName, err)
	}

	if err := adapter.ApplyConfig(cfg); err != nil {
		return nil, fmt.Errorf("apply initial WireGuard config: %w", err)
	}
	if err := adapter.SetUp(); err != nil {
		return nil, fmt.Errorf("bring up WireGuardNT adapter %q: %w", ifName, err)
	}

	cleanup = false
	if logs != nil {
		logs.Info("tunnel", "WireGuardNT adapter %q up (%s, udp:%d, forwarding=true, mtu=%d)",
			ifName, serverAddr, cfg.ListenPort, ipif.NLMTU)
	}
	return &WindowsTunnelBackend{adapter: adapter, ifName: ifName}, nil
}

// ApplyConfig pushes a full interface + peer configuration into WireGuardNT.
func (w *WindowsTunnelBackend) ApplyConfig(cfg wgnt.DeviceConfig) error {
	return w.adapter.ApplyConfig(cfg)
}

// UpdateListenPort hot-swaps the UDP listen port inside WireGuardNT without restarting the adapter.
func (w *WindowsTunnelBackend) UpdateListenPort(port uint16) error {
	return w.adapter.UpdateListenPort(port)
}

// Status reads the live adapter listen port and per-peer handshake/byte counters from WireGuardNT.
func (w *WindowsTunnelBackend) Status() (wgnt.DeviceStatus, error) {
	return w.adapter.Status()
}

// Close closes the open WireGuardNT adapter handle.
func (w *WindowsTunnelBackend) Close() error {
	if w == nil || w.adapter == nil {
		return nil
	}
	return w.adapter.Close()
}

func deterministicGUID(label string) *windows.GUID {
	sum := sha256.Sum256([]byte(label))
	// Mark RFC 4122 version 4 and variant bits on the deterministic digest.
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return &windows.GUID{
		Data1: binary.LittleEndian.Uint32(sum[0:4]),
		Data2: binary.LittleEndian.Uint16(sum[4:6]),
		Data3: binary.LittleEndian.Uint16(sum[6:8]),
		Data4: [8]byte{sum[8], sum[9], sum[10], sum[11], sum[12], sum[13], sum[14], sum[15]},
	}
}

func cleanupDisconnectedIP(target netip.Addr, logs *LogBuffer) {
	ifaces, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagDefault)
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.OperStatus == winipcfg.IfOperStatusUp {
			continue
		}
		for addr := iface.FirstUnicastAddress; addr != nil; addr = addr.Next {
			if ip, ok := netip.AddrFromSlice(addr.Address.IP()); ok && ip == target {
				prefix := netip.PrefixFrom(ip, int(addr.OnLinkPrefixLength))
				if logs != nil {
					logs.Warn("tunnel", "cleaning stale address %s from disconnected adapter %q", prefix, iface.FriendlyName())
				}
				_ = iface.LUID.DeleteIPAddress(prefix)
			}
		}
	}
}
