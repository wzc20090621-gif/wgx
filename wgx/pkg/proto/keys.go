package proto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KeyLength is the byte length of WireGuard X25519 keys and preshared keys.
const KeyLength = 32

// Key represents a 32-byte WireGuard Curve25519 or preshared key.
type Key [KeyLength]byte

// GeneratePrivateKey generates a clamped X25519 private key suitable for WireGuard.
func GeneratePrivateKey() (Key, error) {
	var key Key
	raw, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return key, fmt.Errorf("generate x25519 key: %w", err)
	}
	copy(key[:], raw.Bytes())
	return key, nil
}

// GeneratePresharedKey generates a cryptographically random 32-byte preshared key.
func GeneratePresharedKey() (Key, error) {
	var key Key
	if _, err := rand.Read(key[:]); err != nil {
		return key, fmt.Errorf("generate preshared key: %w", err)
	}
	return key, nil
}

// PublicKey derives the X25519 public key corresponding to this private key.
func (k Key) PublicKey() (Key, error) {
	var out Key
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		return out, fmt.Errorf("invalid private key: %w", err)
	}
	copy(out[:], priv.PublicKey().Bytes())
	return out, nil
}

// Base64 returns the standard padded base64 encoding used in WireGuard configs.
func (k Key) Base64() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// Hex returns the lowercase 64-character hexadecimal encoding used in WireGuard UAPI.
func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

// IsZero reports whether every byte of the key is zero.
func (k Key) IsZero() bool {
	var zero Key
	return subtle.ConstantTimeCompare(k[:], zero[:]) == 1
}

// ParseKeyBase64 decodes a 32-byte WireGuard key from standard base64.
func ParseKeyBase64(s string) (Key, error) {
	var key Key
	trimmed := strings.TrimSpace(s)
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return key, fmt.Errorf("decode base64 key: %w", err)
	}
	if len(raw) != KeyLength {
		return key, fmt.Errorf("invalid key length %d: want %d", len(raw), KeyLength)
	}
	copy(key[:], raw)
	return key, nil
}

// ParseKeyHex decodes a 32-byte WireGuard key from hexadecimal text.
func ParseKeyHex(s string) (Key, error) {
	var key Key
	trimmed := strings.TrimSpace(s)
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return key, fmt.Errorf("decode hex key: %w", err)
	}
	if len(raw) != KeyLength {
		return key, fmt.Errorf("invalid key length %d: want %d", len(raw), KeyLength)
	}
	copy(key[:], raw)
	return key, nil
}

// Equal compares two keys in constant time.
func (k Key) Equal(other Key) bool {
	return subtle.ConstantTimeCompare(k[:], other[:]) == 1
}

var errZeroKey = errors.New("key must not be zero")
