//go:build windows

package wgnt

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"wgx/pkg/proto"
)

const (
	windowsToUnixEpochTicks uint64 = 116444736000000000
	ticksPerSecond          uint64 = 10_000_000
)

// DeviceConfig describes a full WireGuardNT adapter configuration.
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

// DeviceStatus is a Go-friendly snapshot of driver.Adapter.Configuration().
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

// Adapter wraps driver.Adapter with convenience methods for wgx server and client services.
type Adapter struct {
	raw *driver.Adapter
}

// OpenOrCreateAdapter ensures wireguard.dll is staged beside the binary and opens or creates
// a WireGuardNT adapter with the requested deterministic GUID.
func OpenOrCreateAdapter(name string, requestedGUID *windows.GUID) (*Adapter, error) {
	if _, err := EnsureDriverDLL(); err != nil {
		return nil, err
	}
	raw, err := driver.OpenAdapter(name)
	if err != nil {
		raw, err = driver.CreateAdapter(name, "WireGuard", requestedGUID)
		if err != nil {
			return nil, fmt.Errorf("create WireGuardNT adapter %q: %w", name, err)
		}
	}
	return &Adapter{raw: raw}, nil
}

// Close closes the underlying WireGuardNT adapter handle.
func (a *Adapter) Close() error {
	if a == nil || a.raw == nil {
		return nil
	}
	return a.raw.Close()
}

// LUID returns the Windows interface LUID for IP/route configuration.
func (a *Adapter) LUID() winipcfg.LUID {
	return a.raw.LUID()
}

// SetLogging enables or disables WireGuardNT kernel logging.
func (a *Adapter) SetLogging(state driver.AdapterLogState) error {
	return a.raw.SetLogging(state)
}

// SetUp brings the WireGuardNT adapter up.
func (a *Adapter) SetUp() error {
	return a.raw.SetAdapterState(driver.AdapterStateUp)
}

// SetDown brings the WireGuardNT adapter down.
func (a *Adapter) SetDown() error {
	return a.raw.SetAdapterState(driver.AdapterStateDown)
}

// ApplyConfig applies a complete interface + peer configuration (replacing existing peers).
func (a *Adapter) ApplyConfig(cfg DeviceConfig) error {
	iface, size := BuildDriverConfig(cfg)
	if iface == nil || size == 0 {
		return errors.New("empty driver configuration")
	}
	return a.raw.SetConfiguration(iface, size)
}

// UpdateListenPort hot-swaps the adapter UDP listen port without disturbing active peers.
func (a *Adapter) UpdateListenPort(port uint16) error {
	iface, size := BuildListenPortUpdate(port)
	return a.raw.SetConfiguration(iface, size)
}

// UpdatePeerEndpoint hot-swaps a peer endpoint and optionally triggers a keepalive pulse.
func (a *Adapter) UpdatePeerEndpoint(pubKey proto.Key, endpoint netip.AddrPort, origKeepalive uint16, pulseHandshake bool) error {
	if pulseHandshake {
		zero := uint16(0)
		if origKeepalive != 0 {
			iface0, size0 := BuildPeerEndpointUpdate(pubKey, &endpoint, &zero)
			if err := a.raw.SetConfiguration(iface0, size0); err != nil {
				return err
			}
			one := uint16(1)
			iface1, size1 := BuildPeerEndpointUpdate(pubKey, nil, &one)
			if err := a.raw.SetConfiguration(iface1, size1); err != nil {
				return err
			}
			ifaceRestore, sizeRestore := BuildPeerEndpointUpdate(pubKey, nil, &origKeepalive)
			return a.raw.SetConfiguration(ifaceRestore, sizeRestore)
		}

		one := uint16(1)
		iface1, size1 := BuildPeerEndpointUpdate(pubKey, &endpoint, &one)
		if err := a.raw.SetConfiguration(iface1, size1); err != nil {
			return err
		}
		ifaceRestore, sizeRestore := BuildPeerEndpointUpdate(pubKey, nil, &zero)
		return a.raw.SetConfiguration(ifaceRestore, sizeRestore)
	}

	iface, size := BuildPeerEndpointUpdate(pubKey, &endpoint, nil)
	return a.raw.SetConfiguration(iface, size)
}

// PulseHandshake forces WireGuardNT to emit an immediate keepalive/handshake initiation packet.
func (a *Adapter) PulseHandshake(pubKey proto.Key, origKeepalive uint16) error {
	if origKeepalive != 0 {
		zero := uint16(0)
		iface0, size0 := BuildPeerEndpointUpdate(pubKey, nil, &zero)
		if err := a.raw.SetConfiguration(iface0, size0); err != nil {
			return err
		}
	}
	one := uint16(1)
	iface1, size1 := BuildPeerEndpointUpdate(pubKey, nil, &one)
	if err := a.raw.SetConfiguration(iface1, size1); err != nil {
		return err
	}
	if origKeepalive != 1 {
		ifaceRestore, sizeRestore := BuildPeerEndpointUpdate(pubKey, nil, &origKeepalive)
		return a.raw.SetConfiguration(ifaceRestore, sizeRestore)
	}
	return nil
}

// Status queries the current runtime configuration and peer handshake/transfer counters.
func (a *Adapter) Status() (DeviceStatus, error) {
	iface, err := a.raw.Configuration()
	if err != nil {
		return DeviceStatus{}, err
	}
	return ParseDeviceStatus(iface), nil
}

// BuildDriverConfig serializes a full DeviceConfig for driver.Adapter.SetConfiguration.
func BuildDriverConfig(cfg DeviceConfig) (*driver.Interface, uint32) {
	prealloc := unsafe.Sizeof(driver.Interface{}) + uintptr(len(cfg.Peers))*unsafe.Sizeof(driver.Peer{})
	for i := range cfg.Peers {
		prealloc += uintptr(len(cfg.Peers[i].AllowedIPs)) * unsafe.Sizeof(driver.AllowedIP{})
	}

	var b driver.ConfigBuilder
	b.Preallocate(uint32(prealloc))

	ifaceFlags := driver.InterfaceHasPrivateKey | driver.InterfaceReplacePeers
	if cfg.ListenPort > 0 {
		ifaceFlags |= driver.InterfaceHasListenPort
	}
	b.AppendInterface(&driver.Interface{
		Flags:      ifaceFlags,
		ListenPort: cfg.ListenPort,
		PrivateKey: cfg.PrivateKey,
		PeerCount:  uint32(len(cfg.Peers)),
	})

	for i := range cfg.Peers {
		peer := &cfg.Peers[i]
		pFlags := driver.PeerHasPublicKey | driver.PeerHasPersistentKeepalive | driver.PeerReplaceAllowedIPs
		if !peer.PresharedKey.IsZero() {
			pFlags |= driver.PeerHasPresharedKey
		}

		var ep winipcfg.RawSockaddrInet
		if peer.Endpoint != nil && peer.Endpoint.IsValid() {
			if err := ep.SetAddrPort(*peer.Endpoint); err == nil {
				pFlags |= driver.PeerHasEndpoint
			}
		}

		b.AppendPeer(&driver.Peer{
			Flags:               pFlags,
			PublicKey:           peer.PublicKey,
			PresharedKey:        peer.PresharedKey,
			PersistentKeepalive: peer.PersistentKeepalive,
			Endpoint:            ep,
			AllowedIPsCount:     uint32(len(peer.AllowedIPs)),
		})

		for _, prefix := range peer.AllowedIPs {
			masked := prefix.Masked()
			a := &driver.AllowedIP{Cidr: uint8(masked.Bits())}
			copy(a.Address[:], masked.Addr().AsSlice())
			if masked.Addr().Is4() {
				a.AddressFamily = windows.AF_INET
			} else if masked.Addr().Is6() {
				a.AddressFamily = windows.AF_INET6
			}
			b.AppendAllowedIP(a)
		}
	}

	return b.Interface()
}

// BuildListenPortUpdate builds a minimal Interface update that changes only ListenPort.
func BuildListenPortUpdate(port uint16) (*driver.Interface, uint32) {
	var b driver.ConfigBuilder
	b.Preallocate(uint32(unsafe.Sizeof(driver.Interface{})))
	b.AppendInterface(&driver.Interface{
		Flags:      driver.InterfaceHasListenPort,
		ListenPort: port,
	})
	return b.Interface()
}

// BuildPeerEndpointUpdate builds an incremental PeerUpdateOnly configuration block.
func BuildPeerEndpointUpdate(pubKey proto.Key, endpoint *netip.AddrPort, keepalive *uint16) (*driver.Interface, uint32) {
	var b driver.ConfigBuilder
	b.Preallocate(uint32(unsafe.Sizeof(driver.Interface{}) + unsafe.Sizeof(driver.Peer{})))
	b.AppendInterface(&driver.Interface{
		PeerCount: 1,
	})

	pFlags := driver.PeerHasPublicKey | driver.PeerUpdateOnly
	var ep winipcfg.RawSockaddrInet
	if endpoint != nil && endpoint.IsValid() {
		if err := ep.SetAddrPort(*endpoint); err == nil {
			pFlags |= driver.PeerHasEndpoint
		}
	}
	var pka uint16
	if keepalive != nil {
		pFlags |= driver.PeerHasPersistentKeepalive
		pka = *keepalive
	}

	b.AppendPeer(&driver.Peer{
		Flags:               pFlags,
		PublicKey:           pubKey,
		PersistentKeepalive: pka,
		Endpoint:            ep,
	})
	return b.Interface()
}

// ParseDeviceStatus decodes a driver.Interface memory block into Go value types.
func ParseDeviceStatus(iface *driver.Interface) DeviceStatus {
	if iface == nil {
		return DeviceStatus{}
	}
	status := DeviceStatus{
		ListenPort: iface.ListenPort,
		PublicKey:  proto.Key(iface.PublicKey),
		Peers:      make([]PeerStatus, 0, iface.PeerCount),
	}

	var peer *driver.Peer
	for i := uint32(0); i < iface.PeerCount; i++ {
		if peer == nil {
			peer = iface.FirstPeer()
		} else {
			peer = peer.NextPeer()
		}
		if peer == nil {
			break
		}

		ps := PeerStatus{
			PublicKey:           proto.Key(peer.PublicKey),
			HasPresharedKey:     (peer.Flags & driver.PeerHasPresharedKey) != 0,
			PersistentKeepalive: peer.PersistentKeepalive,
			TxBytes:             peer.TxBytes,
			RxBytes:             peer.RxBytes,
			AllowedIPs:          make([]netip.Prefix, 0, peer.AllowedIPsCount),
		}
		if (peer.Flags & driver.PeerHasEndpoint) != 0 {
			ep := peer.Endpoint.AddrPort()
			if ep.IsValid() {
				ps.HasEndpoint = true
				ps.Endpoint = ep
			}
		}
		if hs, ok := filetimeToTime(peer.LastHandshake); ok {
			ps.LastHandshake = hs
			ps.HasHandshake = true
		}

		var aip *driver.AllowedIP
		for j := uint32(0); j < peer.AllowedIPsCount; j++ {
			if aip == nil {
				aip = peer.FirstAllowedIP()
			} else {
				aip = aip.NextAllowedIP()
			}
			if aip == nil {
				break
			}
			if aip.AddressFamily == windows.AF_INET {
				var v4 [4]byte
				copy(v4[:], aip.Address[:4])
				ps.AllowedIPs = append(ps.AllowedIPs, netip.PrefixFrom(netip.AddrFrom4(v4), int(aip.Cidr)))
			} else if aip.AddressFamily == windows.AF_INET6 {
				ps.AllowedIPs = append(ps.AllowedIPs, netip.PrefixFrom(netip.AddrFrom16(aip.Address), int(aip.Cidr)))
			}
		}

		status.Peers = append(status.Peers, ps)
	}

	return status
}

func filetimeToTime(ft uint64) (time.Time, bool) {
	if ft == 0 || ft <= windowsToUnixEpochTicks {
		return time.Time{}, false
	}
	ticks := ft - windowsToUnixEpochTicks
	sec := int64(ticks / ticksPerSecond)
	nsec := int64((ticks % ticksPerSecond) * 100)
	return time.Unix(sec, nsec).UTC(), true
}
