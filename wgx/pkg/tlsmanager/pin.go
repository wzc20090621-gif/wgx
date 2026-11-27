package tlsmanager

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SPKIPin returns the "sha256/<base64>" SubjectPublicKeyInfo fingerprint of cert.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(sum[:])
}

// CertSHA256Hex returns the lowercase hex SHA-256 digest of the DER-encoded certificate.
func CertSHA256Hex(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// VerifyPins returns a tls.Config.VerifyConnection callback that verifies the peer leaf
// certificate is currently within its validity window and matches at least one SPKI pin.
func VerifyPins(pins []string) func(tls.ConnectionState) error {
	normalized := make([]string, 0, len(pins))
	for _, p := range pins {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			normalized = append(normalized, trimmed)
		}
	}

	return func(cs tls.ConnectionState) error {
		if len(normalized) == 0 {
			return errors.New("tlsmanager: no SPKI pins configured")
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tlsmanager: peer presented no certificates")
		}

		leaf := cs.PeerCertificates[0]
		now := time.Now()
		if now.Before(leaf.NotBefore) {
			return fmt.Errorf("tlsmanager: certificate not valid until %s", leaf.NotBefore.Format(time.RFC3339))
		}
		if now.After(leaf.NotAfter) {
			return fmt.Errorf("tlsmanager: certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
		}

		actual := SPKIPin(leaf)
		matched := 0
		for _, want := range normalized {
			if subtle.ConstantTimeCompare([]byte(actual), []byte(want)) == 1 {
				matched = 1
			}
		}
		if matched != 1 {
			return fmt.Errorf("tlsmanager: certificate SPKI pin %s did not match expected pins", actual)
		}
		return nil
	}
}

// ClientTLSConfig builds a client tls.Config. When pins is non-empty, it performs strict
// SPKI pinning (allowing self-signed certificates without OS root installation).
// Otherwise, it uses the OS trust store with standard hostname verification.
func ClientTLSConfig(serverName string, pins []string) *tls.Config {
	cfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	}
	if len(pins) > 0 {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = VerifyPins(pins)
	}
	return cfg
}
