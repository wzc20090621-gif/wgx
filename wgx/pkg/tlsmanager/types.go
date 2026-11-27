package tlsmanager

import "time"

// Mode identifies the active TLS certificate strategy on the 443 rendezvous listener.
type Mode string

const (
	ModeSelfSigned Mode = "self_signed"
	ModeImported   Mode = "imported"
	ModeACME       Mode = "acme"
)

// Valid reports whether m is a recognized TLS mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeSelfSigned, ModeImported, ModeACME:
		return true
	default:
		return false
	}
}

// Config configures a Manager at startup.
type Config struct {
	Mode            Mode
	DataDir         string
	SelfSignedHosts []string
	ImportedCertPEM []byte
	ImportedKeyPEM  []byte
	ACMEDomain      string
	ACMEEmail       string
}

// CertInfo describes the active certificate or ACME configuration for UI display and pairing.
type CertInfo struct {
	Mode          Mode      `json:"mode"`
	Subject       string    `json:"subject,omitempty"`
	DNSNames      []string  `json:"dnsNames,omitempty"`
	IPAddresses   []string  `json:"ipAddresses,omitempty"`
	NotBefore     time.Time `json:"notBefore,omitempty"`
	NotAfter      time.Time `json:"notAfter,omitempty"`
	DaysRemaining int       `json:"daysRemaining,omitempty"`
	SPKIPin       string    `json:"spkiPin,omitempty"`
	SHA256Hex     string    `json:"sha256Hex,omitempty"`
	ACMEDomain    string    `json:"acmeDomain,omitempty"`
	LoadedAt      time.Time `json:"loadedAt"`
}
