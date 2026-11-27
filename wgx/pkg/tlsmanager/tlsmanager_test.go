package tlsmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestSelfSignedPinningAndHotSwap(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(Config{
		Mode:            ModeSelfSigned,
		DataDir:         dir,
		SelfSignedHosts: []string{"127.0.0.1", "wgx.local"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	infoA := mgr.Info()
	if infoA.Mode != ModeSelfSigned || infoA.SPKIPin == "" || infoA.DaysRemaining < 3000 {
		t.Fatalf("unexpected initial cert info: %+v", infoA)
	}
	if pins := mgr.ActivePins(); len(pins) != 1 || pins[0] != infoA.SPKIPin {
		t.Fatalf("ActivePins = %v, want [%s]", pins, infoA.SPKIPin)
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	tlsLn := tls.NewListener(rawLn, mgr.TLSConfig())
	defer tlsLn.Close()

	srv := &http.Server{
		Handler: mgr.HTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		})),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	addr := rawLn.Addr().String()
	doGet := func(tlsCfg *tls.Config) (string, error) {
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				DisableKeepAlives: true,
			},
		}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}

	// Matching pin succeeds.
	if body, err := doGet(ClientTLSConfig("127.0.0.1", []string{infoA.SPKIPin})); err != nil || body != "ok" {
		t.Fatalf("pin A request failed: body=%q err=%v", body, err)
	}

	// Wrong pin fails.
	if _, err := doGet(ClientTLSConfig("127.0.0.1", []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})); err == nil {
		t.Fatal("expected wrong pin to be rejected")
	}

	// Standard system CA fails on self-signed cert without pins.
	if _, err := doGet(ClientTLSConfig("127.0.0.1", nil)); err == nil {
		t.Fatal("expected unpinned client to reject self-signed cert")
	}

	// Hot-swap certificate on the live listener without restarting the server.
	infoB, err := mgr.SwitchToSelfSigned([]string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("SwitchToSelfSigned: %v", err)
	}
	if infoB.SPKIPin == infoA.SPKIPin {
		t.Fatal("expected new self-signed cert to have a new SPKI pin")
	}

	if _, err := doGet(ClientTLSConfig("127.0.0.1", []string{infoA.SPKIPin})); err == nil {
		t.Fatal("expected old pin A to fail after hot swap")
	}
	if body, err := doGet(ClientTLSConfig("127.0.0.1", []string{infoB.SPKIPin})); err != nil || body != "ok" {
		t.Fatalf("pin B request after hot swap failed: body=%q err=%v", body, err)
	}

	// Verify persistence across manager restart.
	reloaded, err := NewManager(Config{Mode: ModeSelfSigned, DataDir: dir})
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if reloaded.Info().SPKIPin != infoB.SPKIPin {
		t.Fatalf("reloaded pin = %s, want %s", reloaded.Info().SPKIPin, infoB.SPKIPin)
	}

	// Also verify ImportPEM hot swap + mismatched key rejection.
	certPEM, keyPEM, _, _, err := GenerateSelfSigned([]string{"127.0.0.1"}, 2)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	_, otherKeyPEM, _, _, err := GenerateSelfSigned([]string{"127.0.0.1"}, 2)
	if err != nil {
		t.Fatalf("GenerateSelfSigned(other): %v", err)
	}
	if _, err := mgr.ImportPEM(certPEM, otherKeyPEM); err == nil {
		t.Fatal("expected mismatched cert/key pair to fail")
	}

	importedInfo, err := mgr.ImportPEM(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ImportPEM: %v", err)
	}
	if importedInfo.Mode != ModeImported {
		t.Fatalf("imported mode = %s, want %s", importedInfo.Mode, ModeImported)
	}
	if body, err := doGet(ClientTLSConfig("127.0.0.1", []string{importedInfo.SPKIPin})); err != nil || body != "ok" {
		t.Fatalf("imported cert hot swap failed: body=%q err=%v", body, err)
	}
}

func TestExpiredCertAndBadPFXRejected(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "expired"},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if _, _, err := LoadPEMPair(certPEM, keyPEM); err == nil {
		t.Fatal("expected expired certificate to be rejected")
	}
	if _, _, _, _, err := LoadPFX([]byte("not-a-pfx"), "1234"); err == nil {
		t.Fatal("expected invalid pfx bytes to fail")
	}
}

func TestACMEModeConfigAndHTTPChallengeFallback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	mgr, err := NewManager(Config{Mode: ModeSelfSigned, DataDir: dir})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if _, err := mgr.SwitchToACME("invalid-host", "a@b.com"); err == nil {
		t.Fatal("expected invalid domain to be rejected")
	}

	info, err := mgr.SwitchToACME("vpn.example.com", "admin@example.com")
	if err != nil {
		t.Fatalf("SwitchToACME: %v", err)
	}
	if info.Mode != ModeACME || info.ACMEDomain != "vpn.example.com" {
		t.Fatalf("unexpected ACME info: %+v", info)
	}
	if pins := mgr.ActivePins(); pins != nil {
		t.Fatalf("expected nil pins in ACME mode, got %v", pins)
	}

	handler := mgr.HTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fallback-ok")
	}))
	req := httptest.NewRequest(http.MethodGet, "http://vpn.example.com/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "fallback-ok" {
		t.Fatalf("unexpected challenge handler fallback response: %d %q", rec.Code, rec.Body.String())
	}
}
