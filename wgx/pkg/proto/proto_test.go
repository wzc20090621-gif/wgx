package proto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func mustTestKeyHex(t *testing.T, hexKey string) Key {
	t.Helper()
	k, err := ParseKeyHex(hexKey)
	if err != nil {
		t.Fatalf("ParseKeyHex(%q): %v", hexKey, err)
	}
	return k
}

// Uses the exact RFC 7748 §6.1 test vector shared with C#, Go, and Android clients.
func TestRendezvousTokenMatchesRFC7748Vector(t *testing.T) {
	clientPriv := mustTestKeyHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	clientPub := mustTestKeyHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	serverPub := mustTestKeyHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

	derivedPub, err := clientPriv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if !derivedPub.Equal(clientPub) {
		t.Fatalf("derived public key mismatch: got %s want %s", derivedPub.Hex(), clientPub.Hex())
	}

	secret, err := DeriveSharedSecret(clientPriv, serverPub, Key{})
	if err != nil {
		t.Fatalf("DeriveSharedSecret: %v", err)
	}
	const wantSecret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
	if got := hex.EncodeToString(secret); got != wantSecret {
		t.Fatalf("shared secret = %s, want %s", got, wantSecret)
	}

	const ts int64 = 1763000000
	const nonce = "00112233445566778899aabbccddeeff"
	pubB64 := clientPub.Base64()
	tok := ComputeToken(secret, pubB64, ts, nonce)

	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	const wantTokenHex = "3fe977b86d3601f8ca92eab48163f04f"
	if got := hex.EncodeToString(raw); got != wantTokenHex {
		t.Fatalf("token hex = %s, want %s", got, wantTokenHex)
	}

	if !VerifyToken(secret, pubB64, ts, nonce, tok) {
		t.Fatal("VerifyToken rejected valid token")
	}
	if VerifyToken(secret, pubB64, ts+1, nonce, tok) {
		t.Fatal("VerifyToken accepted wrong timestamp")
	}
	if VerifyToken(secret, pubB64, ts, nonce, "bad-token") {
		t.Fatal("VerifyToken accepted malformed token")
	}
}

func TestPSKChangesSharedSecretAndBuildForm(t *testing.T) {
	cPriv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	sPriv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	sPub, err := sPriv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	cPub, err := cPriv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatalf("GeneratePresharedKey: %v", err)
	}

	noPSK, err := DeriveSharedSecret(cPriv, sPub, Key{})
	if err != nil {
		t.Fatalf("DeriveSharedSecret(noPSK): %v", err)
	}
	withPSK, err := DeriveSharedSecret(cPriv, sPub, psk)
	if err != nil {
		t.Fatalf("DeriveSharedSecret(withPSK): %v", err)
	}
	serverWithPSK, err := DeriveSharedSecret(sPriv, cPub, psk)
	if err != nil {
		t.Fatalf("DeriveSharedSecret(server): %v", err)
	}
	if string(noPSK) == string(withPSK) {
		t.Fatal("PSK did not alter derived secret")
	}
	if string(withPSK) != string(serverWithPSK) {
		t.Fatal("client and server derived secrets do not match")
	}

	now := time.Unix(1763000100, 0)
	form, err := BuildForm(cPriv, sPub, psk, "down", now)
	if err != nil {
		t.Fatalf("BuildForm: %v", err)
	}
	if form.Get("state") != "down" {
		t.Fatalf("state = %q, want down", form.Get("state"))
	}
	if !VerifyToken(serverWithPSK, form.Get("pubkey"), now.Unix(), form.Get("nonce"), form.Get("token")) {
		t.Fatal("server failed to verify BuildForm output")
	}
}

func TestPairingEncodeDecodeAndValidation(t *testing.T) {
	cPriv, _ := GeneratePrivateKey()
	sPriv, _ := GeneratePrivateKey()
	sPub, _ := sPriv.PublicKey()
	psk, _ := GeneratePresharedKey()
	pinDigest := sha256.Sum256([]byte("test-spki"))
	pin := "sha256/" + base64.StdEncoding.EncodeToString(pinDigest[:])

	payload := PairingPayload{
		V:                1,
		Name:             "phone-1",
		Endpoint:         "203.0.113.10",
		Port:             22345,
		ServerPublicKey:  sPub.Base64(),
		ClientPrivateKey: cPriv.Base64(),
		PresharedKey:     psk.Base64(),
		ClientIP:         "10.254.0.2/32",
		DNS:              []string{"1.1.1.1", "8.8.8.8"},
		RendezvousURL:    "https://203.0.113.10:8443/",
		SNI:              "vpn.example.com",
		Pins:             []string{pin},
	}

	uri, err := EncodePairing(payload)
	if err != nil {
		t.Fatalf("EncodePairing: %v", err)
	}
	if !strings.HasPrefix(uri, PairingPrefix) {
		t.Fatalf("uri missing prefix: %s", uri)
	}
	if len(uri) >= 650 {
		t.Fatalf("pairing URI unexpectedly large for QR code: %d chars", len(uri))
	}

	decoded, err := DecodePairing(uri)
	if err != nil {
		t.Fatalf("DecodePairing: %v", err)
	}
	if decoded.RouteMode != RouteModeExcludeLAN {
		t.Fatalf("default RouteMode = %q, want %q", decoded.RouteMode, RouteModeExcludeLAN)
	}
	if decoded.Port != 22345 || decoded.Endpoint != "203.0.113.10" || decoded.Pins[0] != pin {
		t.Fatalf("decoded mismatch: %+v", decoded)
	}

	badCases := []struct {
		name   string
		mutate func(*PairingPayload)
	}{
		{"wrong_version", func(p *PairingPayload) { p.V = 2 }},
		{"empty_name", func(p *PairingPayload) { p.Name = "" }},
		{"zero_port", func(p *PairingPayload) { p.Port = 0 }},
		{"bad_ip", func(p *PairingPayload) { p.ClientIP = "not-an-ip" }},
		{"bad_rv_scheme", func(p *PairingPayload) { p.RendezvousURL = "ftp://example.com/" }},
		{"bad_pin", func(p *PairingPayload) { p.Pins = []string{"md5/1234"} }},
		{"bad_route_mode", func(p *PairingPayload) { p.RouteMode = "port_hack" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := payload
			cp.Pins = append([]string(nil), payload.Pins...)
			cp.DNS = append([]string(nil), payload.DNS...)
			tc.mutate(&cp)
			if _, err := EncodePairing(cp); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestRenderAndParsePage(t *testing.T) {
	if strings.Contains(strings.ToLower(DefaultPageTemplate), "wireguard") ||
		strings.Contains(strings.ToLower(DefaultPageTemplate), "vpn") {
		t.Fatal("DefaultPageTemplate must not mention wireguard or vpn")
	}

	html := RenderPage("", 22456, 7, 45)
	port, epoch, retry := ParsePage(html)
	if port != 22456 || epoch != 7 || retry != 45*time.Second {
		t.Fatalf("got (%d, %d, %v), want (22456, 7, 45s)", port, epoch, retry)
	}

	empty := RenderPage("", 0, 8, 120)
	port, epoch, retry = ParsePage(empty)
	if port != 0 || epoch != 8 || retry != 120*time.Second {
		t.Fatalf("empty got (%d, %d, %v)", port, epoch, retry)
	}

	overflowPort, _, _ := ParsePage(`<div data-node="99999" data-epoch="1" data-retry="0">`)
	if overflowPort != 0 {
		t.Fatalf("overflow port = %d, want 0", overflowPort)
	}
}
