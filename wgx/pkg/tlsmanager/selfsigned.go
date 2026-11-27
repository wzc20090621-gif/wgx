package tlsmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"time"
)

const defaultSelfSignedYears = 10

// GenerateSelfSigned generates an ECDSA P-256 self-signed leaf certificate with IP and DNS
// SANs parsed from hosts. When hosts is empty, 127.0.0.1 is used as a safe fallback.
func GenerateSelfSigned(hosts []string, validYears int) (certPEM, keyPEM []byte, cert tls.Certificate, info CertInfo, err error) {
	if validYears <= 0 {
		validYears = defaultSelfSignedYears
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "edge-status",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(validYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	seenIP := make(map[netip.Addr]struct{})
	seenDNS := make(map[string]struct{})
	for _, h := range hosts {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if addr, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
			unzone := addr.Unmap()
			if _, ok := seenIP[unzone]; !ok {
				seenIP[unzone] = struct{}{}
				tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(unzone.AsSlice()))
			}
		} else {
			lower := strings.ToLower(trimmed)
			if _, ok := seenDNS[lower]; !ok {
				seenDNS[lower] = struct{}{}
				tmpl.DNSNames = append(tmpl.DNSNames, lower)
			}
		}
	}
	if len(tmpl.IPAddresses) == 0 && len(tmpl.DNSNames) == 0 {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"))
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, fmt.Errorf("marshal pkcs8 key: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	cert, info, err = LoadPEMPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, tls.Certificate{}, CertInfo{}, err
	}
	info.Mode = ModeSelfSigned
	return certPEM, keyPEM, cert, info, nil
}
