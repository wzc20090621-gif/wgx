package tlsmanager

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const (
	selfSignedCertFile = "selfsigned.crt"
	selfSignedKeyFile  = "selfsigned.key"
	importedCertFile   = "imported.crt"
	importedKeyFile    = "imported.key"
	acmeCacheDirName   = "acme-cache"
)

type managedState struct {
	mode Mode
	cert *tls.Certificate
	info CertInfo
	acme *autocert.Manager
}

// Manager manages hot-swappable TLS certificates across self-signed, imported, and ACME modes.
type Manager struct {
	dataDir         string
	selfSignedHosts []string
	mu              sync.Mutex
	state           atomic.Pointer[managedState]
}

// NewManager initializes a Manager and loads or generates the certificate for cfg.Mode.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeSelfSigned
	}
	if !cfg.Mode.Valid() {
		return nil, fmt.Errorf("unsupported tls mode %q", cfg.Mode)
	}

	m := &Manager{
		dataDir:         cfg.DataDir,
		selfSignedHosts: append([]string(nil), cfg.SelfSignedHosts...),
	}
	if m.dataDir != "" {
		if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
			return nil, fmt.Errorf("create tls data dir: %w", err)
		}
	}

	switch cfg.Mode {
	case ModeSelfSigned:
		if err := m.initSelfSigned(cfg.SelfSignedHosts); err != nil {
			return nil, err
		}
	case ModeImported:
		if len(cfg.ImportedCertPEM) > 0 || len(cfg.ImportedKeyPEM) > 0 {
			if _, err := m.ImportPEM(cfg.ImportedCertPEM, cfg.ImportedKeyPEM); err != nil {
				return nil, err
			}
		} else {
			certPEM, keyPEM, err := m.readPair(importedCertFile, importedKeyFile)
			if err != nil {
				return nil, fmt.Errorf("load persisted imported certificate: %w", err)
			}
			cert, info, err := LoadPEMPair(certPEM, keyPEM)
			if err != nil {
				return nil, err
			}
			m.state.Store(&managedState{mode: ModeImported, cert: &cert, info: info})
		}
	case ModeACME:
		if _, err := m.SwitchToACME(cfg.ACMEDomain, cfg.ACMEEmail); err != nil {
			return nil, err
		}
	}

	return m, nil
}

func (m *Manager) initSelfSigned(hosts []string) error {
	if certPEM, keyPEM, err := m.readPair(selfSignedCertFile, selfSignedKeyFile); err == nil {
		if cert, info, parseErr := LoadPEMPair(certPEM, keyPEM); parseErr == nil && info.DaysRemaining >= 30 {
			info.Mode = ModeSelfSigned
			m.state.Store(&managedState{mode: ModeSelfSigned, cert: &cert, info: info})
			return nil
		}
	}
	_, err := m.SwitchToSelfSigned(hosts)
	return err
}

// TLSConfig returns a *tls.Config whose GetCertificate reads the current state lock-free.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.getCertificate,
		NextProtos: []string{
			"h2",
			"http/1.1",
			acme.ALPNProto,
		},
	}
}

func (m *Manager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	st := m.state.Load()
	if st == nil {
		return nil, errors.New("tlsmanager: no active certificate state")
	}
	if st.mode == ModeACME && st.acme != nil {
		return st.acme.GetCertificate(hello)
	}
	if st.cert == nil {
		return nil, errors.New("tlsmanager: certificate not loaded")
	}
	return st.cert, nil
}

// HTTPChallengeHandler wraps fallback to handle ACME HTTP-01 challenges when ModeACME is active.
func (m *Manager) HTTPChallengeHandler(fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := m.state.Load()
		if st != nil && st.mode == ModeACME && st.acme != nil {
			st.acme.HTTPHandler(fallback).ServeHTTP(w, r)
			return
		}
		if fallback != nil {
			fallback.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// SwitchToSelfSigned generates a fresh ECDSA self-signed certificate and activates it immediately.
func (m *Manager) SwitchToSelfSigned(hosts []string) (CertInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(hosts) == 0 {
		hosts = m.selfSignedHosts
	} else {
		m.selfSignedHosts = append([]string(nil), hosts...)
	}

	certPEM, keyPEM, cert, info, err := GenerateSelfSigned(hosts, defaultSelfSignedYears)
	if err != nil {
		return CertInfo{}, err
	}
	if err := m.writePair(selfSignedCertFile, selfSignedKeyFile, certPEM, keyPEM); err != nil {
		return CertInfo{}, err
	}

	m.state.Store(&managedState{mode: ModeSelfSigned, cert: &cert, info: info})
	return info, nil
}

// ImportPEM validates, persists, and hot-swaps a user-provided PEM certificate and private key.
func (m *Manager) ImportPEM(certPEM, keyPEM []byte) (CertInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cert, info, err := LoadPEMPair(certPEM, keyPEM)
	if err != nil {
		return CertInfo{}, err
	}
	if err := m.writePair(importedCertFile, importedKeyFile, certPEM, keyPEM); err != nil {
		return CertInfo{}, err
	}

	m.state.Store(&managedState{mode: ModeImported, cert: &cert, info: info})
	return info, nil
}

// ImportPFX decodes a PKCS#12 bundle, persists normalized PEM files, and hot-swaps the certificate.
func (m *Manager) ImportPFX(pfxBytes []byte, password string) (CertInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	certPEM, keyPEM, cert, info, err := LoadPFX(pfxBytes, password)
	if err != nil {
		return CertInfo{}, err
	}
	if err := m.writePair(importedCertFile, importedKeyFile, certPEM, keyPEM); err != nil {
		return CertInfo{}, err
	}

	m.state.Store(&managedState{mode: ModeImported, cert: &cert, info: info})
	return info, nil
}

// SwitchToACME configures automatic Let's Encrypt issuance and renewal for domain.
func (m *Manager) SwitchToACME(domain, email string) (CertInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	trimmedDomain := strings.ToLower(strings.TrimSpace(domain))
	if trimmedDomain == "" || !strings.Contains(trimmedDomain, ".") {
		return CertInfo{}, errors.New("valid public domain is required for ACME mode")
	}

	var cache autocert.Cache
	if m.dataDir != "" {
		cacheDir := filepath.Join(m.dataDir, acmeCacheDirName)
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return CertInfo{}, fmt.Errorf("create acme cache dir: %w", err)
		}
		cache = autocert.DirCache(cacheDir)
	}

	acmeMgr := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(trimmedDomain),
		Cache:      cache,
		Email:      strings.TrimSpace(email),
	}
	info := CertInfo{
		Mode:       ModeACME,
		DNSNames:   []string{trimmedDomain},
		ACMEDomain: trimmedDomain,
		LoadedAt:   time.Now(),
	}
	m.state.Store(&managedState{
		mode: ModeACME,
		info: info,
		acme: acmeMgr,
	})
	return info, nil
}

// Info returns metadata about the currently active TLS mode and certificate.
func (m *Manager) Info() CertInfo {
	st := m.state.Load()
	if st == nil {
		return CertInfo{}
	}
	return st.info
}

// ActivePins returns the SPKI pins that should be embedded in newly issued pairing payloads.
// ACME certificates rely on standard OS trust roots and therefore return nil.
func (m *Manager) ActivePins() []string {
	st := m.state.Load()
	if st == nil || st.mode == ModeACME || st.info.SPKIPin == "" {
		return nil
	}
	return []string{st.info.SPKIPin}
}

func (m *Manager) readPair(certName, keyName string) ([]byte, []byte, error) {
	if m.dataDir == "" {
		return nil, nil, os.ErrNotExist
	}
	certPEM, err := os.ReadFile(filepath.Join(m.dataDir, certName))
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(m.dataDir, keyName))
	if err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

func (m *Manager) writePair(certName, keyName string, certPEM, keyPEM []byte) error {
	if m.dataDir == "" {
		return nil
	}
	if err := atomicWriteFile(filepath.Join(m.dataDir, certName), certPEM, 0o600); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(m.dataDir, keyName), keyPEM, 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
