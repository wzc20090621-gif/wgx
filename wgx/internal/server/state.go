package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
	"wgx/pkg/wgnt"
)

const (
	defaultInterfaceName      = "wgx_server"
	defaultSubnet             = "10.254.0.0/24"
	defaultMTU                = 1420
	defaultCurrentPort        = 22180
	defaultPortPoolStart      = 22000
	defaultPortPoolEnd        = 22999
	defaultBadPortTTLSec      = 86400
	defaultRotationCooldown   = 300
	defaultPerPeerCooldown    = 30
	defaultActiveGateSec      = 210
	defaultRendezvousListen   = ":8443"
	defaultWebListen          = "127.0.0.1:19090"
	defaultNetNatName         = "WgxNat"
	defaultUpstreamMTU        = 1380
	defaultObfsJunk           = 3
	defaultObfsPad            = 64
	currentStateVersion       = 2
)

// UpstreamConfig stores persisted L3 chained second-hop (二跳级联) settings.
// When Enabled is true and Profile is present, wgx-server terminates downstream client
// WGX sessions and forwards decrypted IPv4 traffic via an in-process stateful NAT router
// into an upstream WGX tunnel to Hop 2 without modifying the host OS routing table.
type UpstreamConfig struct {
	Enabled         bool                  `json:"enabled"`
	Profile         *proto.PairingPayload `json:"profile,omitempty"`
	LastPort        uint16                `json:"lastPort,omitempty"`
	LastEpoch       int64                 `json:"lastEpoch,omitempty"`
	MTU             uint32                `json:"mtu,omitempty"`
	AllowPeerToPeer bool                  `json:"allowPeerToPeer"`
}

// Clone returns a deep copy of u.
func (u UpstreamConfig) Clone() UpstreamConfig {
	cp := u
	if u.Profile != nil {
		p := *u.Profile
		p.DNS = append([]string(nil), u.Profile.DNS...)
		p.Pins = append([]string(nil), u.Profile.Pins...)
		cp.Profile = &p
	}
	return cp
}

// TLSState stores persisted TLS configuration matching tlsmanager.Config.
type TLSState struct {
	Mode            tlsmanager.Mode `json:"mode"`
	SelfSignedHosts []string        `json:"selfSignedHosts,omitempty"`
	ACMEDomain      string          `json:"acmeDomain,omitempty"`
	ACMEEmail       string          `json:"acmeEmail,omitempty"`
}

// PeerRecord stores a provisioned client device on the server.
type PeerRecord struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	PublicKey    string    `json:"publicKey"`
	PrivateKey   string    `json:"privateKey,omitempty"`
	PresharedKey string    `json:"presharedKey,omitempty"`
	Address      string    `json:"address"`
	Enabled      bool      `json:"enabled"`
	KeyHidden    bool      `json:"keyHidden"`
	CreatedAt    time.Time `json:"createdAt"`
}

// PairingOptions customizes pairing payload generation for a single export action.
type PairingOptions struct {
	IncludePins      *bool
	RouteMode        proto.RouteMode
	EndpointOverride string
}

// ServerState is the single source of truth persisted atomically in state.json.
type ServerState struct {
	Version              int               `json:"version"`
	ServerPrivateKey     string            `json:"serverPrivateKey"`
	ServerPublicKey      string            `json:"serverPublicKey"`
	InterfaceName        string            `json:"interfaceName"`
	Subnet               string            `json:"subnet"`
	MTU                  uint32            `json:"mtu"`
	PublicEndpoint       string            `json:"publicEndpoint"`
	CurrentPort          uint16            `json:"currentPort"`
	PortPoolStart        uint16            `json:"portPoolStart"`
	PortPoolEnd          uint16            `json:"portPoolEnd"`
	BlockedPorts         []uint16          `json:"blockedPorts"`
	BadPorts             map[uint16]int64  `json:"badPorts"`
	BadPortTTLSec        int64             `json:"badPortTtlSec"`
	RotationCooldownSec  int64             `json:"rotationCooldownSec"`
	PerPeerCooldownSec   int64             `json:"perPeerCooldownSec"`
	ActiveGateEnabled    bool              `json:"activeGateEnabled"`
	ActiveGateSec        int64             `json:"activeGateSec"`
	Epoch                int64             `json:"epoch"`
	LastRotationUnix     int64             `json:"lastRotationUnix"`
	RendezvousListenAddr string            `json:"rendezvousListenAddr"`
	RendezvousPublicURL  string            `json:"rendezvousPublicUrl"`
	RendezvousSNI        string            `json:"rendezvousSni"`
	HTTPChallengeAddr    string            `json:"httpChallengeAddr"`
	WebListenAddr        string            `json:"webListenAddr"`
	AdminToken           string            `json:"adminToken"`
	TLS                  TLSState          `json:"tls"`
	PageTemplate         string            `json:"pageTemplate,omitempty"`
	DNS                  []string            `json:"dns"`
	DefaultRouteMode     proto.RouteMode     `json:"defaultRouteMode"`
	ObfsEnabled          bool                `json:"obfsEnabled"`
	ObfsKey              string              `json:"obfsKey,omitempty"`
	ObfsJunk             int                 `json:"obfsJunk"`
	ObfsPad              int                 `json:"obfsPad"`
	AllowLegacyRaw       bool                `json:"allowLegacyRaw"`
	TLSBridgeEnabled     bool                `json:"tlsBridgeEnabled"`
	DefaultTransportMode proto.TransportMode `json:"defaultTransportMode,omitempty"`
	NetNatName           string              `json:"netNatName"`
	Upstream             UpstreamConfig      `json:"upstream,omitempty"`
	Peers                []PeerRecord        `json:"peers"`
}

// Clone returns a deep copy of s so callers can inspect slices and maps without holding locks.
func (s ServerState) Clone() ServerState {
	cp := s
	cp.BlockedPorts = append([]uint16(nil), s.BlockedPorts...)
	cp.DNS = append([]string(nil), s.DNS...)
	cp.TLS.SelfSignedHosts = append([]string(nil), s.TLS.SelfSignedHosts...)
	cp.Upstream = s.Upstream.Clone()
	if s.BadPorts != nil {
		cp.BadPorts = make(map[uint16]int64, len(s.BadPorts))
		for k, v := range s.BadPorts {
			cp.BadPorts[k] = v
		}
	} else {
		cp.BadPorts = make(map[uint16]int64)
	}
	if s.Peers != nil {
		cp.Peers = make([]PeerRecord, len(s.Peers))
		copy(cp.Peers, s.Peers)
	} else {
		cp.Peers = []PeerRecord{}
	}
	return cp
}

// StateStore guards thread-safe mutations and atomic JSON persistence of ServerState.
type StateStore struct {
	mu    sync.RWMutex
	path  string
	state ServerState
}

// OpenStateStore loads an existing state.json or initializes a new one with generated keys and defaults.
// It returns (store, created, err).
func OpenStateStore(path string) (*StateStore, bool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, false, errors.New("state path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("create state dir: %w", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("read state file: %w", err)
		}
		st, initErr := newDefaultState()
		if initErr != nil {
			return nil, false, initErr
		}
		store := &StateStore{path: path, state: st}
		if saveErr := store.saveLocked(); saveErr != nil {
			return nil, false, saveErr
		}
		return store, true, nil
	}

	var st ServerState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false, fmt.Errorf("parse state file %s: %w", path, err)
	}
	if err := applyStateDefaults(&st); err != nil {
		return nil, false, fmt.Errorf("normalize state file %s: %w", path, err)
	}
	store := &StateStore{path: path, state: st}
	return store, false, nil
}

// LoadExistingState reads state.json without creating or modifying files on disk.
func LoadExistingState(path string) (ServerState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerState{}, err
	}
	var st ServerState
	if err := json.Unmarshal(raw, &st); err != nil {
		return ServerState{}, fmt.Errorf("parse state file %s: %w", path, err)
	}
	if err := applyStateDefaults(&st); err != nil {
		return ServerState{}, err
	}
	return st.Clone(), nil
}

func newDefaultState() (ServerState, error) {
	priv, err := proto.GeneratePrivateKey()
	if err != nil {
		return ServerState{}, err
	}
	pub, err := priv.PublicKey()
	if err != nil {
		return ServerState{}, err
	}
	token, err := randomHex(16)
	if err != nil {
		return ServerState{}, err
	}
	obfsKey, err := randomBase64(32)
	if err != nil {
		return ServerState{}, err
	}

	st := ServerState{
		Version:              currentStateVersion,
		ServerPrivateKey:     priv.Base64(),
		ServerPublicKey:      pub.Base64(),
		InterfaceName:        defaultInterfaceName,
		Subnet:               defaultSubnet,
		MTU:                  defaultMTU,
		CurrentPort:          defaultCurrentPort,
		PortPoolStart:        defaultPortPoolStart,
		PortPoolEnd:          defaultPortPoolEnd,
		BlockedPorts:         []uint16{11180},
		BadPorts:             make(map[uint16]int64),
		BadPortTTLSec:        defaultBadPortTTLSec,
		RotationCooldownSec:  defaultRotationCooldown,
		PerPeerCooldownSec:   defaultPerPeerCooldown,
		ActiveGateEnabled:    true,
		ActiveGateSec:        defaultActiveGateSec,
		Epoch:                1,
		RendezvousListenAddr: defaultRendezvousListen,
		WebListenAddr:        defaultWebListen,
		AdminToken:           token,
		TLS: TLSState{
			Mode:            tlsmanager.ModeSelfSigned,
			SelfSignedHosts: []string{"127.0.0.1", "localhost"},
		},
		DNS:                  []string{"1.1.1.1", "8.8.8.8"},
		DefaultRouteMode:     proto.RouteModeExcludeLAN,
		ObfsEnabled:          true,
		ObfsKey:              obfsKey,
		ObfsJunk:             defaultObfsJunk,
		ObfsPad:              defaultObfsPad,
		AllowLegacyRaw:       true,
		TLSBridgeEnabled:     true,
		DefaultTransportMode: proto.TransportModeAuto,
		NetNatName:           defaultNetNatName,
		Upstream: UpstreamConfig{
			Enabled:         false,
			MTU:             defaultUpstreamMTU,
			AllowPeerToPeer: false,
		},
		Peers: []PeerRecord{},
	}
	return st, nil
}

func applyStateDefaults(st *ServerState) error {
	migratedV2 := st.Version < currentStateVersion
	if migratedV2 {
		st.Version = currentStateVersion
		// Migrate v1.0-v1.2 states cleanly: enable dual-mode obfuscation + legacy raw compatibility + :443 TLS fallback,
		// and upgrade the legacy 60s active-peer gate default (< 120s WireGuard rekey) to 210s.
		st.ObfsEnabled = true
		st.AllowLegacyRaw = true
		st.TLSBridgeEnabled = true
		if st.ObfsJunk == 0 {
			st.ObfsJunk = defaultObfsJunk
		}
		if st.ObfsPad == 0 {
			st.ObfsPad = defaultObfsPad
		}
		if st.ActiveGateSec == 60 {
			st.ActiveGateSec = defaultActiveGateSec
		}
	}
	if strings.TrimSpace(st.ServerPrivateKey) == "" {
		priv, err := proto.GeneratePrivateKey()
		if err != nil {
			return err
		}
		pub, err := priv.PublicKey()
		if err != nil {
			return err
		}
		st.ServerPrivateKey = priv.Base64()
		st.ServerPublicKey = pub.Base64()
	} else {
		priv, err := proto.ParseKeyBase64(st.ServerPrivateKey)
		if err != nil {
			return fmt.Errorf("invalid server private key: %w", err)
		}
		pub, err := priv.PublicKey()
		if err != nil {
			return fmt.Errorf("derive server public key: %w", err)
		}
		st.ServerPrivateKey = priv.Base64()
		st.ServerPublicKey = pub.Base64()
	}

	if strings.TrimSpace(st.InterfaceName) == "" {
		st.InterfaceName = defaultInterfaceName
	}
	if strings.TrimSpace(st.Subnet) == "" {
		st.Subnet = defaultSubnet
	}
	if st.MTU == 0 {
		st.MTU = defaultMTU
	}
	if st.PortPoolStart == 0 {
		st.PortPoolStart = defaultPortPoolStart
	}
	if st.PortPoolEnd == 0 || st.PortPoolEnd < st.PortPoolStart {
		if st.PortPoolStart <= defaultPortPoolEnd {
			st.PortPoolEnd = defaultPortPoolEnd
		} else {
			st.PortPoolEnd = st.PortPoolStart + 999
		}
	}
	if st.CurrentPort == 0 {
		st.CurrentPort = defaultCurrentPort
		if st.CurrentPort < st.PortPoolStart || st.CurrentPort > st.PortPoolEnd {
			st.CurrentPort = st.PortPoolStart
		}
	}
	if st.BadPorts == nil {
		st.BadPorts = make(map[uint16]int64)
	}
	if st.BadPortTTLSec <= 0 {
		st.BadPortTTLSec = defaultBadPortTTLSec
	}
	if st.RotationCooldownSec <= 0 {
		st.RotationCooldownSec = defaultRotationCooldown
	}
	if st.PerPeerCooldownSec <= 0 {
		st.PerPeerCooldownSec = defaultPerPeerCooldown
	}
	if st.ActiveGateSec <= 0 {
		st.ActiveGateSec = defaultActiveGateSec
	}
	if st.Epoch <= 0 {
		st.Epoch = 1
	}
	if strings.TrimSpace(st.RendezvousListenAddr) == "" {
		st.RendezvousListenAddr = defaultRendezvousListen
	}
	if strings.TrimSpace(st.WebListenAddr) == "" {
		st.WebListenAddr = defaultWebListen
	}
	if strings.TrimSpace(st.AdminToken) == "" {
		tok, err := randomHex(16)
		if err != nil {
			return err
		}
		st.AdminToken = tok
	}
	if !st.TLS.Mode.Valid() {
		st.TLS.Mode = tlsmanager.ModeSelfSigned
	}
	if len(st.TLS.SelfSignedHosts) == 0 {
		st.TLS.SelfSignedHosts = []string{"127.0.0.1", "localhost"}
	}
	if st.DNS == nil {
		st.DNS = []string{"1.1.1.1", "8.8.8.8"}
	}
	if !st.DefaultRouteMode.Valid() {
		st.DefaultRouteMode = proto.RouteModeExcludeLAN
	}
	if strings.TrimSpace(st.ObfsKey) == "" {
		ok, err := randomBase64(32)
		if err != nil {
			return err
		}
		st.ObfsKey = ok
	} else {
		rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(st.ObfsKey))
		if err != nil || len(rawKey) != 32 {
			ok, gErr := randomBase64(32)
			if gErr != nil {
				return gErr
			}
			st.ObfsKey = ok
		} else {
			st.ObfsKey = base64.StdEncoding.EncodeToString(rawKey)
		}
	}
	if st.ObfsJunk < 0 || st.ObfsJunk > 16 {
		st.ObfsJunk = defaultObfsJunk
	}
	if st.ObfsPad < 0 || st.ObfsPad > 256 {
		st.ObfsPad = defaultObfsPad
	}
	if !st.DefaultTransportMode.Valid() {
		st.DefaultTransportMode = proto.TransportModeAuto
	}
	if strings.TrimSpace(st.NetNatName) == "" {
		st.NetNatName = defaultNetNatName
	}
	if st.Upstream.MTU == 0 {
		st.Upstream.MTU = defaultUpstreamMTU
	} else if st.Upstream.MTU < 576 || st.Upstream.MTU > 65535 {
		return fmt.Errorf("invalid upstream MTU %d (want 576..65535)", st.Upstream.MTU)
	}
	if st.Upstream.Profile != nil {
		if err := st.Upstream.Profile.Validate(); err != nil {
			return fmt.Errorf("invalid upstream pairing profile: %w", err)
		}
		if st.Upstream.LastPort == 0 {
			st.Upstream.LastPort = st.Upstream.Profile.Port
		}
	} else {
		st.Upstream.Enabled = false
	}
	if st.Peers == nil {
		st.Peers = []PeerRecord{}
	}
	return nil
}

// Path returns the filesystem path of state.json.
func (s *StateStore) Path() string {
	return s.path
}

// Snapshot returns a deep copy of the current server state.
func (s *StateStore) Snapshot() ServerState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Clone()
}

// Update atomically applies fn to a copy of ServerState and persists it if fn succeeds.
func (s *StateStore) Update(fn func(*ServerState) error) (ServerState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.state.Clone()
	if err := fn(&candidate); err != nil {
		return ServerState{}, err
	}
	prev := s.state
	s.state = candidate
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return ServerState{}, err
	}
	return s.state.Clone(), nil
}

func (s *StateStore) saveLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteFileSync(s.path, raw, 0o600)
}

func atomicWriteFileSync(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("open temp state file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp state file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace state file: %w", err)
	}
	return nil
}

// ServerAddressPrefix computes the server adapter IP address and subnet prefix (e.g. 10.254.0.1/24).
func (s *StateStore) ServerAddressPrefix() (netip.Prefix, error) {
	st := s.Snapshot()
	return serverAddressFromSubnet(st.Subnet)
}

func serverAddressFromSubnet(subnet string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse subnet %q: %w", subnet, err)
	}
	masked := prefix.Masked()
	if !masked.Addr().Is4() {
		return netip.Prefix{}, errors.New("only IPv4 server subnets are supported")
	}
	if masked.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("subnet %s is too small (need at least /30)", masked)
	}
	baseU32 := binary.BigEndian.Uint32(masked.Addr().AsSlice())
	var ipBytes [4]byte
	binary.BigEndian.PutUint32(ipBytes[:], baseU32+1)
	return netip.PrefixFrom(netip.AddrFrom4(ipBytes), masked.Bits()), nil
}

// BuildDeviceConfig converts the persisted state (including all enabled peers) into a wgnt.DeviceConfig.
func (s *StateStore) BuildDeviceConfig() (wgnt.DeviceConfig, error) {
	st := s.Snapshot()
	priv, err := proto.ParseKeyBase64(st.ServerPrivateKey)
	if err != nil {
		return wgnt.DeviceConfig{}, fmt.Errorf("server private key: %w", err)
	}

	peers := make([]wgnt.PeerConfig, 0, len(st.Peers))
	for _, p := range st.Peers {
		if !p.Enabled {
			continue
		}
		pub, err := proto.ParseKeyBase64(p.PublicKey)
		if err != nil {
			return wgnt.DeviceConfig{}, fmt.Errorf("peer %q public key: %w", p.Name, err)
		}
		var psk proto.Key
		if strings.TrimSpace(p.PresharedKey) != "" {
			psk, err = proto.ParseKeyBase64(p.PresharedKey)
			if err != nil {
				return wgnt.DeviceConfig{}, fmt.Errorf("peer %q preshared key: %w", p.Name, err)
			}
		}
		addrPrefix, err := netip.ParsePrefix(p.Address)
		if err != nil {
			return wgnt.DeviceConfig{}, fmt.Errorf("peer %q address: %w", p.Name, err)
		}
		peers = append(peers, wgnt.PeerConfig{
			PublicKey:    pub,
			PresharedKey: psk,
			AllowedIPs:   []netip.Prefix{addrPrefix.Masked()},
		})
	}

	return wgnt.DeviceConfig{
		PrivateKey: priv,
		ListenPort: st.CurrentPort,
		Peers:      peers,
	}, nil
}

// AddPeer creates a new client peer with freshly generated keys and the next available /32 IPv4 address.
func (s *StateStore) AddPeer(name string, usePSK bool) (PeerRecord, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return PeerRecord{}, errors.New("device name is required")
	}

	priv, err := proto.GeneratePrivateKey()
	if err != nil {
		return PeerRecord{}, err
	}
	pub, err := priv.PublicKey()
	if err != nil {
		return PeerRecord{}, err
	}
	var pskStr string
	if usePSK {
		psk, err := proto.GeneratePresharedKey()
		if err != nil {
			return PeerRecord{}, err
		}
		pskStr = psk.Base64()
	}
	id, err := randomHex(6)
	if err != nil {
		return PeerRecord{}, err
	}

	var created PeerRecord
	_, err = s.Update(func(st *ServerState) error {
		for _, existing := range st.Peers {
			if strings.EqualFold(existing.Name, trimmed) {
				return fmt.Errorf("device name %q already exists", trimmed)
			}
			if existing.ID == id {
				newID, rErr := randomHex(6)
				if rErr != nil {
					return rErr
				}
				id = newID
			}
		}

		nextIP, allocErr := allocateNextPeerIP(st.Subnet, st.Peers)
		if allocErr != nil {
			return allocErr
		}

		created = PeerRecord{
			ID:           id,
			Name:         trimmed,
			PublicKey:    pub.Base64(),
			PrivateKey:   priv.Base64(),
			PresharedKey: pskStr,
			Address:      nextIP.String(),
			Enabled:      true,
			CreatedAt:    time.Now().UTC(),
		}
		st.Peers = append(st.Peers, created)
		return nil
	})
	if err != nil {
		return PeerRecord{}, err
	}
	return created, nil
}

func allocateNextPeerIP(subnet string, peers []PeerRecord) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse subnet %q: %w", subnet, err)
	}
	masked := prefix.Masked()
	if !masked.Addr().Is4() {
		return netip.Prefix{}, errors.New("only IPv4 subnets are supported")
	}
	if masked.Bits() > 30 {
		return netip.Prefix{}, fmt.Errorf("subnet %s has no room for client peers", masked)
	}

	used := make(map[netip.Addr]bool, len(peers)+2)
	baseU32 := binary.BigEndian.Uint32(masked.Addr().AsSlice())
	hostCount := uint32(1) << uint32(32-masked.Bits())
	bcastU32 := baseU32 + hostCount - 1

	for _, p := range peers {
		if ap, parseErr := netip.ParsePrefix(p.Address); parseErr == nil {
			used[ap.Addr()] = true
		}
	}

	// Start at +2 because +0 is network and +1 is reserved for the server adapter.
	for candidateU32 := baseU32 + 2; candidateU32 < bcastU32; candidateU32++ {
		var ipBytes [4]byte
		binary.BigEndian.PutUint32(ipBytes[:], candidateU32)
		addr := netip.AddrFrom4(ipBytes)
		if !used[addr] {
			return netip.PrefixFrom(addr, 32), nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("subnet %s IP pool exhausted", masked)
}

// SetPeerEnabled enables or disables a peer by ID.
func (s *StateStore) SetPeerEnabled(id string, enabled bool) (PeerRecord, error) {
	var updated PeerRecord
	_, err := s.Update(func(st *ServerState) error {
		idx := findPeerIndexByID(st.Peers, id)
		if idx < 0 {
			return fmt.Errorf("peer %q not found", id)
		}
		st.Peers[idx].Enabled = enabled
		updated = st.Peers[idx]
		return nil
	})
	return updated, err
}

// DeletePeer permanently removes a peer record by ID.
func (s *StateStore) DeletePeer(id string) (PeerRecord, error) {
	var removed PeerRecord
	_, err := s.Update(func(st *ServerState) error {
		idx := findPeerIndexByID(st.Peers, id)
		if idx < 0 {
			return fmt.Errorf("peer %q not found", id)
		}
		removed = st.Peers[idx]
		st.Peers = append(st.Peers[:idx], st.Peers[idx+1:]...)
		return nil
	})
	return removed, err
}

// HidePeerPrivateKey clears the stored client private key after pairing so screenshots/backups cannot expose it.
func (s *StateStore) HidePeerPrivateKey(id string) (PeerRecord, error) {
	var updated PeerRecord
	_, err := s.Update(func(st *ServerState) error {
		idx := findPeerIndexByID(st.Peers, id)
		if idx < 0 {
			return fmt.Errorf("peer %q not found", id)
		}
		st.Peers[idx].PrivateKey = ""
		st.Peers[idx].KeyHidden = true
		updated = st.Peers[idx]
		return nil
	})
	return updated, err
}

// RotatePeerKeys replaces the device's WireGuard private/public keypair and preshared key.
func (s *StateStore) RotatePeerKeys(id string) (PeerRecord, error) {
	priv, err := proto.GeneratePrivateKey()
	if err != nil {
		return PeerRecord{}, err
	}
	pub, err := priv.PublicKey()
	if err != nil {
		return PeerRecord{}, err
	}
	psk, err := proto.GeneratePresharedKey()
	if err != nil {
		return PeerRecord{}, err
	}

	var updated PeerRecord
	_, err = s.Update(func(st *ServerState) error {
		idx := findPeerIndexByID(st.Peers, id)
		if idx < 0 {
			return fmt.Errorf("peer %q not found", id)
		}
		st.Peers[idx].PrivateKey = priv.Base64()
		st.Peers[idx].PublicKey = pub.Base64()
		if st.Peers[idx].PresharedKey != "" {
			st.Peers[idx].PresharedKey = psk.Base64()
		}
		st.Peers[idx].KeyHidden = false
		updated = st.Peers[idx]
		return nil
	})
	return updated, err
}

// FindEnabledPeerByPubKey looks up an enabled peer matching the provided base64 public key.
func (s *StateStore) FindEnabledPeerByPubKey(pubKeyB64 string) (PeerRecord, bool) {
	trimmed := strings.TrimSpace(pubKeyB64)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.Peers {
		if p.Enabled && p.PublicKey == trimmed {
			return p, true
		}
	}
	return PeerRecord{}, false
}

// ResetAdminToken replaces the Web UI admin token (generating a random 32-char hex token when custom is empty).
func (s *StateStore) ResetAdminToken(custom string) (string, error) {
	tok := strings.TrimSpace(custom)
	if tok == "" {
		generated, err := randomHex(16)
		if err != nil {
			return "", err
		}
		tok = generated
	} else if len(tok) < 8 {
		return "", errors.New("admin token must be at least 8 characters")
	}

	_, err := s.Update(func(st *ServerState) error {
		st.AdminToken = tok
		return nil
	})
	return tok, err
}

// ImportUpstreamURI validates a Hop 2 wgx://v1/... pairing URI and saves it into UpstreamConfig.
func (s *StateStore) ImportUpstreamURI(uri string, enable bool, mtu uint32, allowP2P *bool) (UpstreamConfig, error) {
	payload, err := proto.DecodePairing(uri)
	if err != nil {
		return UpstreamConfig{}, fmt.Errorf("invalid upstream pairing URI: %w", err)
	}
	if mtu != 0 && (mtu < 576 || mtu > 65535) {
		return UpstreamConfig{}, fmt.Errorf("upstream MTU must be between 576 and 65535 (got %d)", mtu)
	}

	var updated UpstreamConfig
	_, err = s.Update(func(st *ServerState) error {
		if strings.EqualFold(payload.ServerPublicKey, st.ServerPublicKey) {
			return errors.New("upstream pairing points to this server's own public key (self-loop rejected)")
		}
		p := payload
		st.Upstream.Profile = &p
		st.Upstream.LastPort = p.Port
		st.Upstream.LastEpoch = 0
		st.Upstream.Enabled = enable
		if mtu != 0 {
			st.Upstream.MTU = mtu
		} else if st.Upstream.MTU == 0 {
			st.Upstream.MTU = defaultUpstreamMTU
		}
		if allowP2P != nil {
			st.Upstream.AllowPeerToPeer = *allowP2P
		}
		updated = st.Upstream.Clone()
		return nil
	})
	return updated, err
}

// SetUpstreamEnabled enables or disables L3 chained second-hop mode.
func (s *StateStore) SetUpstreamEnabled(enabled bool) (UpstreamConfig, error) {
	var updated UpstreamConfig
	_, err := s.Update(func(st *ServerState) error {
		if enabled && st.Upstream.Profile == nil {
			return errors.New("no upstream Hop 2 pairing profile imported yet")
		}
		st.Upstream.Enabled = enabled
		updated = st.Upstream.Clone()
		return nil
	})
	return updated, err
}

// UpdateUpstreamSettings updates mutable upstream parameters (MTU and peer-to-peer policy).
func (s *StateStore) UpdateUpstreamSettings(mtu uint32, allowP2P bool) (UpstreamConfig, error) {
	if mtu == 0 {
		mtu = defaultUpstreamMTU
	}
	if mtu < 576 || mtu > 65535 {
		return UpstreamConfig{}, fmt.Errorf("upstream MTU must be between 576 and 65535 (got %d)", mtu)
	}
	var updated UpstreamConfig
	_, err := s.Update(func(st *ServerState) error {
		st.Upstream.MTU = mtu
		st.Upstream.AllowPeerToPeer = allowP2P
		updated = st.Upstream.Clone()
		return nil
	})
	return updated, err
}

// UpdateUpstreamEndpointState records the latest negotiated Hop 2 UDP port and epoch.
func (s *StateStore) UpdateUpstreamEndpointState(port uint16, epoch int64) error {
	if port == 0 {
		return nil
	}
	_, err := s.Update(func(st *ServerState) error {
		if st.Upstream.Profile == nil {
			return nil
		}
		st.Upstream.LastPort = port
		if epoch > 0 {
			st.Upstream.LastEpoch = epoch
		}
		return nil
	})
	return err
}

// ClearUpstream disables chained mode and removes the stored Hop 2 pairing profile.
func (s *StateStore) ClearUpstream() error {
	_, err := s.Update(func(st *ServerState) error {
		st.Upstream.Enabled = false
		st.Upstream.Profile = nil
		st.Upstream.LastPort = 0
		st.Upstream.LastEpoch = 0
		return nil
	})
	return err
}

// BuildPairingPayload constructs a validated proto.PairingPayload for the named peer.
func (s *StateStore) BuildPairingPayload(peerID string, activePins []string, opts PairingOptions) (proto.PairingPayload, error) {
	st := s.Snapshot()
	idx := findPeerIndexByID(st.Peers, peerID)
	if idx < 0 {
		return proto.PairingPayload{}, fmt.Errorf("peer %q not found", peerID)
	}
	peer := st.Peers[idx]
	if peer.KeyHidden || strings.TrimSpace(peer.PrivateKey) == "" {
		return proto.PairingPayload{}, errors.New("device private key is hidden on server; rotate device keys to generate a new pairing code")
	}

	endpoint := strings.TrimSpace(opts.EndpointOverride)
	if endpoint == "" {
		endpoint = strings.TrimSpace(st.PublicEndpoint)
	}
	if endpoint == "" {
		endpoint = strings.TrimSpace(st.TLS.ACMEDomain)
	}
	if endpoint == "" {
		return proto.PairingPayload{}, errors.New("public endpoint IP or domain is not configured; set PublicEndpoint in settings first")
	}

	rvURL := strings.TrimSpace(st.RendezvousPublicURL)
	if rvURL == "" {
		rvHost := endpoint
		if st.TLS.Mode == tlsmanager.ModeACME && strings.TrimSpace(st.TLS.ACMEDomain) != "" {
			rvHost = strings.TrimSpace(st.TLS.ACMEDomain)
		}
		rvPort := extractListenPort(st.RendezvousListenAddr, 443)
		hostPort := formatURLHostPort(rvHost, rvPort)
		rvURL = "https://" + hostPort + "/"
	}

	var pins []string
	switch st.TLS.Mode {
	case tlsmanager.ModeSelfSigned:
		if len(activePins) == 0 {
			return proto.PairingPayload{}, errors.New("self-signed TLS mode requires active SPKI pin")
		}
		pins = append([]string(nil), activePins...)
	case tlsmanager.ModeImported:
		include := true
		if opts.IncludePins != nil {
			include = *opts.IncludePins
		}
		if include && len(activePins) > 0 {
			pins = append([]string(nil), activePins...)
		}
	case tlsmanager.ModeACME:
		pins = nil
	}

	routeMode := opts.RouteMode
	if routeMode == "" {
		routeMode = st.DefaultRouteMode
	}

	payload := proto.PairingPayload{
		V:                1,
		Name:             peer.Name,
		Endpoint:         endpoint,
		Port:             st.CurrentPort,
		ServerPublicKey:  st.ServerPublicKey,
		ClientPrivateKey: peer.PrivateKey,
		PresharedKey:     peer.PresharedKey,
		ClientIP:         peer.Address,
		DNS:              append([]string(nil), st.DNS...),
		RendezvousURL:    rvURL,
		SNI:              strings.TrimSpace(st.RendezvousSNI),
		Pins:             pins,
		RouteMode:        routeMode,
		TransportMode:    st.DefaultTransportMode,
	}
	if st.ObfsEnabled && strings.TrimSpace(st.ObfsKey) != "" {
		payload.ObfsKey = st.ObfsKey
		payload.ObfsJunk = st.ObfsJunk
		payload.ObfsPad = st.ObfsPad
	}
	if err := payload.Validate(); err != nil {
		return proto.PairingPayload{}, err
	}
	return payload, nil
}

func findPeerIndexByID(peers []PeerRecord, id string) int {
	for i := range peers {
		if peers[i].ID == id {
			return i
		}
	}
	return -1
}

func extractListenPort(listenAddr string, fallback uint16) uint16 {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fallback
	}
	var port uint16
	if _, scanErr := fmt.Sscanf(portStr, "%d", &port); scanErr == nil && port > 0 {
		return port
	}
	return fallback
}

func formatURLHostPort(host string, port uint16) string {
	host = strings.TrimSpace(host)
	// Strip existing brackets before calling net.JoinHostPort or bracket formatting.
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if port == 0 || port == 443 {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func randomBase64(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}
