package proto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// DeriveSharedSecret computes X25519(privateKey, peerPublicKey) and optionally mixes in
// presharedKey via HMAC-SHA256(presharedKey, secret). Byte-for-byte compatible with the
// existing Windows, Android, and C# rendezvous implementations.
func DeriveSharedSecret(privateKey, peerPublicKey, presharedKey Key) ([]byte, error) {
	curve := ecdh.X25519()

	priv, err := curve.NewPrivateKey(privateKey[:])
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}

	pub, err := curve.NewPublicKey(peerPublicKey[:])
	if err != nil {
		return nil, fmt.Errorf("peer public key: %w", err)
	}

	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}

	if !presharedKey.IsZero() {
		mac := hmac.New(sha256.New, presharedKey[:])
		mac.Write(secret)
		secret = mac.Sum(nil)
	}

	return secret, nil
}

// ComputeToken builds base64url(HMAC-SHA256(sharedSecret, "pubkey|ts|nonce")[:16]).
func ComputeToken(sharedSecret []byte, pubKeyBase64 string, timestamp int64, nonce string) string {
	mac := hmac.New(sha256.New, sharedSecret)
	fmt.Fprintf(mac, "%s|%d|%s", pubKeyBase64, timestamp, nonce)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// VerifyToken checks provided against the expected token using constant-time comparison.
func VerifyToken(sharedSecret []byte, pubKeyBase64 string, timestamp int64, nonce, provided string) bool {
	decodedProvided, err := base64.RawURLEncoding.DecodeString(provided)
	if err != nil || len(decodedProvided) != 16 {
		return false
	}
	expectedStr := ComputeToken(sharedSecret, pubKeyBase64, timestamp, nonce)
	decodedExpected, err := base64.RawURLEncoding.DecodeString(expectedStr)
	if err != nil {
		return false
	}
	return hmac.Equal(decodedExpected, decodedProvided)
}

// NewNonce generates a 16-byte cryptographic nonce encoded as 32 lowercase hex characters.
func NewNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// BuildForm constructs an authenticated rendezvous POST form for the given client identity.
func BuildForm(clientPriv, serverPub, psk Key, state string, now time.Time) (url.Values, error) {
	clientPub, err := clientPriv.PublicKey()
	if err != nil {
		return nil, err
	}
	secret, err := DeriveSharedSecret(clientPriv, serverPub, psk)
	if err != nil {
		return nil, err
	}
	nonce, err := NewNonce()
	if err != nil {
		return nil, err
	}

	pubB64 := clientPub.Base64()
	ts := now.Unix()
	form := url.Values{
		"pubkey": {pubB64},
		"ts":     {strconv.FormatInt(ts, 10)},
		"nonce":  {nonce},
		"token":  {ComputeToken(secret, pubB64, ts, nonce)},
	}
	if state != "" {
		form.Set("state", state)
	}
	return form, nil
}
