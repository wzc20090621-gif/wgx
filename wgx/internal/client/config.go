package client

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"wgx/pkg/proto"
	"wgx/pkg/route"
)

const (
	defaultClientInterfaceName     = "wgx0"
	defaultSafeConnectTimeoutSec   = 5
	defaultDNSProxyListenAddr      = "127.0.0.53:53"
	defaultDirectDNSUpstream       = "223.5.5.5:53"
	defaultLocalProxyAddr          = "127.0.0.1:10808"
	defaultClientWebListenAddr     = "127.0.0.1:19091"
	clientStateFileName            = "client.json"
)

// ClientState holds all persisted client configuration, imported pairing credentials,
// split-tunneling preferences, Safe Connect settings, and local proxy configuration.
type ClientState struct {
	Version               int                   `json:"version"`
	InterfaceName         string                `json:"interfaceName"`
	Profile               *proto.PairingPayload `json:"profile,omitempty"`
	LastPort              uint16                `json:"lastPort,omitempty"`
	LastEpoch             int64                 `json:"lastEpoch,omitempty"`
	TransportMode         proto.TransportMode   `json:"transportMode,omitempty"`
	RouteMode             proto.RouteMode       `json:"routeMode"`
	CustomMode            route.CustomMode      `json:"customMode"`
	CustomExcludeLAN      bool                  `json:"customExcludeLan"`
	CustomCIDRs           []string              `json:"customCidrs"`
	CustomDomains         []string              `json:"customDomains"`
	SafeConnect           bool                  `json:"safeConnect"`
	SafeConnectTimeoutSec int                   `json:"safeConnectTimeoutSec"`
	KillSwitch            bool                  `json:"killSwitch"`
	DNSProxyEnabled       bool                  `json:"dnsProxyEnabled"`
	DNSProxyListenAddr    string                `json:"dnsProxyListenAddr"`
	DirectDNS             string                `json:"directDns"`
	LocalProxyEnabled     bool                  `json:"localProxyEnabled"`
	LocalProxyAddr        string                `json:"localProxyAddr"`
	LocalProxyMode        string                `json:"localProxyMode"`
	WebListenAddr         string                `json:"webListenAddr"`
	UIToken               string                `json:"uiToken"`
}

// Clone returns a deep copy of s safe for reading outside locks.
func (s ClientState) Clone() ClientState {
	cp := s
	cp.CustomCIDRs = append([]string(nil), s.CustomCIDRs...)
	cp.CustomDomains = append([]string(nil), s.CustomDomains...)
	if s.Profile != nil {
		p := *s.Profile
		p.DNS = append([]string(nil), s.Profile.DNS...)
		p.Pins = append([]string(nil), s.Profile.Pins...)
		cp.Profile = &p
	}
	return cp
}

// ClientStore guards atomic mutations and disk persistence of ClientState.
type ClientStore struct {
	mu    sync.RWMutex
	path  string
	state ClientState
}

// OpenClientStore loads client.json if present, or initializes defaults and persists atomically.
func OpenClientStore(path string) (*ClientStore, bool, error) {
	if strings.TrimSpace(path) == "" {
		return nil, false, errors.New("client config path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, fmt.Errorf("create client config dir: %w", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("read client config: %w", err)
		}
		st, dErr := newDefaultClientState()
		if dErr != nil {
			return nil, false, dErr
		}
		store := &ClientStore{path: path, state: st}
		if sErr := store.saveLocked(); sErr != nil {
			return nil, false, sErr
		}
		return store, true, nil
	}

	var st ClientState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false, fmt.Errorf("parse client config %s: %w", path, err)
	}
	if err := applyClientDefaults(&st); err != nil {
		return nil, false, err
	}
	return &ClientStore{path: path, state: st}, false, nil
}

// LoadExistingClientState reads client.json without creating or modifying files on disk.
func LoadExistingClientState(path string) (ClientState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ClientState{}, err
	}
	var st ClientState
	if err := json.Unmarshal(raw, &st); err != nil {
		return ClientState{}, fmt.Errorf("parse client config %s: %w", path, err)
	}
	if err := applyClientDefaults(&st); err != nil {
		return ClientState{}, err
	}
	return st.Clone(), nil
}

func newDefaultClientState() (ClientState, error) {
	tok, err := randomClientHex(16)
	if err != nil {
		return ClientState{}, err
	}
	return ClientState{
		Version:               1,
		InterfaceName:         defaultClientInterfaceName,
		TransportMode:         proto.TransportModeAuto,
		RouteMode:             proto.RouteModeExcludeLAN,
		CustomMode:            route.CustomModeBypass,
		CustomExcludeLAN:      true,
		CustomCIDRs:           []string{},
		CustomDomains:         []string{},
		SafeConnect:           true,
		SafeConnectTimeoutSec: defaultSafeConnectTimeoutSec,
		KillSwitch:            false,
		DNSProxyEnabled:       true,
		DNSProxyListenAddr:    defaultDNSProxyListenAddr,
		DirectDNS:             defaultDirectDNSUpstream,
		LocalProxyEnabled:     false,
		LocalProxyAddr:        defaultLocalProxyAddr,
		LocalProxyMode:        "auto",
		WebListenAddr:         defaultClientWebListenAddr,
		UIToken:               tok,
	}, nil
}

func applyClientDefaults(st *ClientState) error {
	if st.Version == 0 {
		st.Version = 1
	}
	if strings.TrimSpace(st.InterfaceName) == "" {
		st.InterfaceName = defaultClientInterfaceName
	}
	if !st.TransportMode.Valid() {
		st.TransportMode = proto.TransportModeAuto
	}
	if !st.RouteMode.Valid() {
		st.RouteMode = proto.RouteModeExcludeLAN
	}
	if st.CustomMode != route.CustomModeBypass && st.CustomMode != route.CustomModeOnly {
		st.CustomMode = route.CustomModeBypass
	}
	if st.CustomCIDRs == nil {
		st.CustomCIDRs = []string{}
	}
	if st.CustomDomains == nil {
		st.CustomDomains = []string{}
	}
	if st.SafeConnectTimeoutSec <= 0 {
		st.SafeConnectTimeoutSec = defaultSafeConnectTimeoutSec
	}
	if strings.TrimSpace(st.DNSProxyListenAddr) == "" {
		st.DNSProxyListenAddr = defaultDNSProxyListenAddr
	}
	if strings.TrimSpace(st.DirectDNS) == "" {
		st.DirectDNS = defaultDirectDNSUpstream
	}
	if strings.TrimSpace(st.LocalProxyAddr) == "" {
		st.LocalProxyAddr = defaultLocalProxyAddr
	}
	switch strings.ToLower(strings.TrimSpace(st.LocalProxyMode)) {
	case "auto", "tunnel", "direct":
		st.LocalProxyMode = strings.ToLower(strings.TrimSpace(st.LocalProxyMode))
	default:
		st.LocalProxyMode = "auto"
	}
	if strings.TrimSpace(st.WebListenAddr) == "" {
		st.WebListenAddr = defaultClientWebListenAddr
	}
	if strings.TrimSpace(st.UIToken) == "" {
		tok, err := randomClientHex(16)
		if err != nil {
			return err
		}
		st.UIToken = tok
	}
	if st.Profile != nil {
		if err := st.Profile.Validate(); err != nil {
			return fmt.Errorf("stored profile invalid: %w", err)
		}
	}
	return nil
}

// Snapshot returns a deep copy of the stored ClientState.
func (s *ClientStore) Snapshot() ClientState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Clone()
}

// Update atomically executes fn on a cloned state and saves client.json on success.
func (s *ClientStore) Update(fn func(*ClientState) error) (ClientState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.state.Clone()
	if err := fn(&candidate); err != nil {
		return ClientState{}, err
	}
	prev := s.state
	s.state = candidate
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return ClientState{}, err
	}
	return s.state.Clone(), nil
}

// ImportPairingURI validates a wgx://v1/... URI and stores it as the active client profile.
func (s *ClientStore) ImportPairingURI(uri string) (proto.PairingPayload, error) {
	payload, err := proto.DecodePairing(uri)
	if err != nil {
		return proto.PairingPayload{}, err
	}
	_, err = s.Update(func(st *ClientState) error {
		p := payload
		st.Profile = &p
		st.LastPort = p.Port
		st.LastEpoch = 0
		if p.RouteMode.Valid() {
			st.RouteMode = p.RouteMode
		}
		if p.TransportMode.Valid() {
			st.TransportMode = p.TransportMode
		} else {
			st.TransportMode = proto.TransportModeAuto
		}
		return nil
	})
	if err != nil {
		return proto.PairingPayload{}, err
	}
	return payload, nil
}

// DeriveVPNSubnet determines the WireGuard internal subnet prefix from the client's assigned CIDR.
func DeriveVPNSubnet(clientIPStr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(clientIPStr))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse client IP %q: %w", clientIPStr, err)
	}
	if prefix.Addr().Is4() && prefix.Bits() == 32 {
		return netip.PrefixFrom(prefix.Addr(), 24).Masked(), nil
	}
	return prefix.Masked(), nil
}

// ComputeTunnelRoutes calculates the effective VPN subnet and split-tunnel IPv4 prefixes for st.
func ComputeTunnelRoutes(st ClientState) (vpnSubnet netip.Prefix, allowed []netip.Prefix, err error) {
	if st.Profile == nil {
		return netip.Prefix{}, nil, errors.New("no pairing profile imported")
	}
	vpnSubnet, err = DeriveVPNSubnet(st.Profile.ClientIP)
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	cidrs, err := route.ParseCIDRList(st.CustomCIDRs)
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	if _, err := route.NewDomainMatcher(st.CustomDomains); err != nil {
		return netip.Prefix{}, nil, err
	}

	allowed, err = route.ComputeAllowedIPs(st.RouteMode, vpnSubnet, route.CustomRules{
		Mode:       st.CustomMode,
		ExcludeLAN: st.CustomExcludeLAN,
		CIDRs:      cidrs,
		Domains:    st.CustomDomains,
	})
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	return vpnSubnet, allowed, nil
}

// HijacksDefaultRoute reports whether st routes general internet traffic through the tunnel.
func HijacksDefaultRoute(st ClientState) bool {
	return st.RouteMode != proto.RouteModeCustom || st.CustomMode != route.CustomModeOnly
}

func (s *ClientStore) saveLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal client state: %w", err)
	}
	raw = append(raw, '\n')
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp client state: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp client state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp client state: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp client state: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace client state: %w", err)
	}
	return nil
}

func randomClientHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
