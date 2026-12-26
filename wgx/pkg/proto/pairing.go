package proto

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// PairingPrefix is the URI prefix for wgx v1 pairing strings and QR codes.
const PairingPrefix = "wgx://v1/"

// RouteMode selects the split-tunnel routing strategy applied on clients.
type RouteMode string

const (
	RouteModeGlobal     RouteMode = "global"
	RouteModeExcludeLAN RouteMode = "exclude_lan"
	RouteModeCustom     RouteMode = "custom"
)

// Valid reports whether m is one of the supported routing modes.
func (m RouteMode) Valid() bool {
	switch m {
	case RouteModeGlobal, RouteModeExcludeLAN, RouteModeCustom:
		return true
	default:
		return false
	}
}

// TransportMode selects how a WGX client carries WireGuard packets to the server.
type TransportMode string

const (
	TransportModeAuto    TransportMode = "auto"
	TransportModeObfsUDP TransportMode = "obfs_udp"
	TransportModeTLS443  TransportMode = "tls443"
	TransportModeRawUDP  TransportMode = "raw_udp"
)

// Valid reports whether m is one of the supported transport modes.
func (m TransportMode) Valid() bool {
	switch m {
	case TransportModeAuto, TransportModeObfsUDP, TransportModeTLS443, TransportModeRawUDP:
		return true
	default:
		return false
	}
}

// PairingPayload carries all credentials and rendezvous parameters for one client device.
type PairingPayload struct {
	V                int           `json:"v"`
	Name             string        `json:"n"`
	Endpoint         string        `json:"ep"`
	Port             uint16        `json:"p"`
	ServerPublicKey  string        `json:"spub"`
	ClientPrivateKey string        `json:"cpriv"`
	PresharedKey     string        `json:"psk,omitempty"`
	ClientIP         string        `json:"ip"`
	DNS              []string      `json:"dns,omitempty"`
	RendezvousURL    string        `json:"rv"`
	SNI              string        `json:"sni,omitempty"`
	Pins             []string      `json:"pins,omitempty"`
	RouteMode        RouteMode     `json:"rt,omitempty"`
	ObfsKey          string        `json:"ok,omitempty"`
	ObfsJunk         int           `json:"oj,omitempty"`
	ObfsPad          int           `json:"op,omitempty"`
	TransportMode    TransportMode `json:"tr,omitempty"`
}

// Validate checks all required fields, normalizes defaults, and rejects malformed values.
func (p *PairingPayload) Validate() error {
	if p == nil {
		return errors.New("pairing payload is nil")
	}
	if p.V != 1 {
		return fmt.Errorf("unsupported pairing version %d", p.V)
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("device name is required")
	}
	p.Endpoint = strings.TrimSpace(p.Endpoint)
	if p.Endpoint == "" {
		return errors.New("endpoint host is required")
	}
	if p.Port == 0 {
		return errors.New("port must be between 1 and 65535")
	}

	spub, err := ParseKeyBase64(p.ServerPublicKey)
	if err != nil {
		return fmt.Errorf("server public key: %w", err)
	}
	if spub.IsZero() {
		return fmt.Errorf("server public key: %w", errZeroKey)
	}
	p.ServerPublicKey = spub.Base64()

	cpriv, err := ParseKeyBase64(p.ClientPrivateKey)
	if err != nil {
		return fmt.Errorf("client private key: %w", err)
	}
	if cpriv.IsZero() {
		return fmt.Errorf("client private key: %w", errZeroKey)
	}
	p.ClientPrivateKey = cpriv.Base64()

	if strings.TrimSpace(p.PresharedKey) != "" {
		psk, err := ParseKeyBase64(p.PresharedKey)
		if err != nil {
			return fmt.Errorf("preshared key: %w", err)
		}
		if psk.IsZero() {
			return fmt.Errorf("preshared key: %w", errZeroKey)
		}
		p.PresharedKey = psk.Base64()
	}

	prefix, err := netip.ParsePrefix(strings.TrimSpace(p.ClientIP))
	if err != nil {
		return fmt.Errorf("client ip: %w", err)
	}
	p.ClientIP = prefix.String()

	for i, rawDNS := range p.DNS {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawDNS))
		if err != nil {
			return fmt.Errorf("dns[%d]: %w", i, err)
		}
		p.DNS[i] = addr.String()
	}

	p.RendezvousURL = strings.TrimSpace(p.RendezvousURL)
	parsedRV, err := url.Parse(p.RendezvousURL)
	if err != nil {
		return fmt.Errorf("rendezvous url: %w", err)
	}
	if (parsedRV.Scheme != "https" && parsedRV.Scheme != "http") || parsedRV.Host == "" {
		return errors.New("rendezvous url must be an absolute http(s) URL")
	}

	for i, pin := range p.Pins {
		trimmedPin := strings.TrimSpace(pin)
		if !strings.HasPrefix(trimmedPin, "sha256/") {
			return fmt.Errorf("pins[%d]: must start with sha256/", i)
		}
		digest, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(trimmedPin, "sha256/"))
		if err != nil || len(digest) != 32 {
			return fmt.Errorf("pins[%d]: invalid sha256 base64 digest", i)
		}
		p.Pins[i] = trimmedPin
	}

	p.SNI = strings.TrimSpace(p.SNI)
	if p.RouteMode == "" {
		p.RouteMode = RouteModeExcludeLAN
	} else if !p.RouteMode.Valid() {
		return fmt.Errorf("invalid route mode %q", p.RouteMode)
	}

	p.ObfsKey = strings.TrimSpace(p.ObfsKey)
	if p.ObfsKey != "" {
		okBytes, err := base64.StdEncoding.DecodeString(p.ObfsKey)
		if err != nil || len(okBytes) != 32 {
			return errors.New("obfs key must be 32 bytes base64")
		}
		p.ObfsKey = base64.StdEncoding.EncodeToString(okBytes)
	}
	if p.ObfsJunk < 0 || p.ObfsJunk > 16 {
		return fmt.Errorf("invalid obfs junk count %d (want 0..16)", p.ObfsJunk)
	}
	if p.ObfsPad < 0 || p.ObfsPad > 256 {
		return fmt.Errorf("invalid obfs pad size %d (want 0..256)", p.ObfsPad)
	}
	if p.TransportMode != "" && !p.TransportMode.Valid() {
		return fmt.Errorf("invalid transport mode %q", p.TransportMode)
	}

	return nil
}

// EncodePairing validates and serializes a PairingPayload into a wgx://v1/... URI.
func EncodePairing(p PairingPayload) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal pairing: %w", err)
	}
	return PairingPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairing parses and validates a wgx://v1/... URI into a PairingPayload.
func DecodePairing(uri string) (PairingPayload, error) {
	var payload PairingPayload
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, PairingPrefix) {
		return payload, errors.New("pairing string must start with " + PairingPrefix)
	}
	encoded := strings.TrimPrefix(trimmed, PairingPrefix)
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return payload, fmt.Errorf("decode pairing base64url: %w", err)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return payload, fmt.Errorf("decode pairing json: %w", err)
	}
	if err := payload.Validate(); err != nil {
		return payload, err
	}
	return payload, nil
}
