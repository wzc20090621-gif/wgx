package tlsmanager

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/crypto/pkcs12"
)

// LoadPEMPair validates a PEM-encoded certificate chain and private key pair.
func LoadPEMPair(certPEM, keyPEM []byte) (tls.Certificate, CertInfo, error) {
	if len(bytes.TrimSpace(certPEM)) == 0 || len(bytes.TrimSpace(keyPEM)) == 0 {
		return tls.Certificate{}, CertInfo{}, errors.New("certificate and private key PEM must not be empty")
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, CertInfo{}, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, CertInfo{}, errors.New("certificate chain is empty")
	}

	leaf := cert.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, CertInfo{}, fmt.Errorf("parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}

	now := time.Now()
	if now.After(leaf.NotAfter) {
		return tls.Certificate{}, CertInfo{}, fmt.Errorf("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
	}
	if now.Before(leaf.NotBefore) {
		return tls.Certificate{}, CertInfo{}, fmt.Errorf("certificate not valid until %s", leaf.NotBefore.Format(time.RFC3339))
	}

	return cert, buildCertInfo(ModeImported, leaf, now, ""), nil
}

// LoadPFX decodes a PKCS#12 (.pfx/.p12) archive, orders the matching leaf certificate first,
// and normalizes the extracted certificate chain and private key to PEM.
func LoadPFX(pfxBytes []byte, password string) (certPEM, keyPEM []byte, cert tls.Certificate, info CertInfo, err error) {
	if len(pfxBytes) == 0 {
		return nil, nil, tls.Certificate{}, CertInfo{}, errors.New("pfx payload is empty")
	}

	blocks, err := pkcs12.ToPEM(pfxBytes, password)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("decode pfx: %w", err)
	}

	var (
		certBlocks []*pem.Block
		keyBlock   *pem.Block
		privSigner crypto.Signer
	)
	for _, b := range blocks {
		switch b.Type {
		case "CERTIFICATE":
			certBlocks = append(certBlocks, &pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			if keyBlock == nil {
				signer, parseErr := parseSignerFromBlockBytes(b.Bytes)
				if parseErr != nil {
					return nil, nil, tls.Certificate{}, CertInfo{}, parseErr
				}
				privSigner = signer
				keyBlock = &pem.Block{Type: b.Type, Bytes: b.Bytes}
			}
		}
	}

	if keyBlock == nil || privSigner == nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, errors.New("pfx does not contain a private key")
	}
	if len(certBlocks) == 0 {
		return nil, nil, tls.Certificate{}, CertInfo{}, errors.New("pfx does not contain any certificates")
	}

	// Ensure the certificate matching the private key is placed first for tls.X509KeyPair.
	ordered := make([]*pem.Block, 0, len(certBlocks))
	var others []*pem.Block
	for _, cb := range certBlocks {
		parsed, parseErr := x509.ParseCertificate(cb.Bytes)
		if parseErr != nil {
			return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("parse pfx certificate: %w", parseErr)
		}
		if len(ordered) == 0 && publicKeysEqual(parsed.PublicKey, privSigner.Public()) {
			ordered = append(ordered, cb)
		} else {
			others = append(others, cb)
		}
	}
	ordered = append(ordered, others...)

	var certBuf bytes.Buffer
	for _, cb := range ordered {
		if err := pem.Encode(&certBuf, cb); err != nil {
			return nil, nil, tls.Certificate{}, CertInfo{}, err
		}
	}
	certPEM = certBuf.Bytes()
	keyPEM = pem.EncodeToMemory(keyBlock)

	cert, info, err = LoadPEMPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, err
	}
	return certPEM, keyPEM, cert, info, nil
}

func parseSignerFromBlockBytes(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported private key encoding in pfx")
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ka := a.(type) {
	case *rsa.PublicKey:
		kb, ok := b.(*rsa.PublicKey)
		return ok && ka.Equal(kb)
	case *ecdsa.PublicKey:
		kb, ok := b.(*ecdsa.PublicKey)
		return ok && ka.Equal(kb)
	case ed25519.PublicKey:
		kb, ok := b.(ed25519.PublicKey)
		return ok && ka.Equal(kb)
	default:
		return false
	}
}

func buildCertInfo(mode Mode, leaf *x509.Certificate, now time.Time, acmeDomain string) CertInfo {
	ips := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	days := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
	return CertInfo{
		Mode:          mode,
		Subject:       leaf.Subject.String(),
		DNSNames:      append([]string(nil), leaf.DNSNames...),
		IPAddresses:   ips,
		NotBefore:     leaf.NotBefore,
		NotAfter:      leaf.NotAfter,
		DaysRemaining: days,
		SPKIPin:       SPKIPin(leaf),
		SHA256Hex:     CertSHA256Hex(leaf),
		ACMEDomain:    acmeDomain,
		LoadedAt:      now,
	}
}
