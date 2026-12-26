package obfs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	// NonceSize is the per-packet random nonce length in bytes.
	NonceSize = 8
	// LengthFieldSize is the encrypted 2-byte big-endian original WireGuard payload length.
	LengthFieldSize = 2
	// TagSize is the truncated HMAC-SHA256 authentication tag length in bytes.
	TagSize = 4
	// Overhead is the minimum per-packet byte overhead before random padding.
	Overhead = NonceSize + LengthFieldSize + TagSize
	// MinWGPayloadSize is the smallest valid WireGuard packet (32-byte keepalive).
	MinWGPayloadSize = 32
	// MaxWirePacketSize caps obfuscated datagrams below typical 1500B Ethernet MTU minus IPv4/UDP headers (1472B).
	MaxWirePacketSize = 1452

	DefaultJunkCount = 3
	DefaultMaxPad    = 64

	encKeyLabel = "wgx-obfs-v1-enc"
	macKeyLabel = "wgx-obfs-v1-mac"
)

// Config configures the WGX-OBFS-v1 packet obfuscation codec.
type Config struct {
	Key       []byte // 32-byte master obfuscation key
	JunkCount int    // Number of junk UDP packets sent before handshake (0..16)
	MaxPad    int    // Maximum random padding bytes per packet (0..256)
}

// Codec performs stateless per-packet obfuscation (AES-256-CTR + random padding + 4B HMAC-SHA256 tag).
// It is safe for concurrent use by multiple goroutines.
type Codec struct {
	block     cipher.Block
	macKey    [32]byte
	junkCount int
	maxPad    int
}

// NewCodec builds a Codec from cfg.
func NewCodec(cfg Config) (*Codec, error) {
	if len(cfg.Key) != 32 {
		return nil, fmt.Errorf("obfs key must be 32 bytes (got %d)", len(cfg.Key))
	}
	if cfg.JunkCount < 0 || cfg.JunkCount > 16 {
		return nil, fmt.Errorf("obfs junk count must be 0..16 (got %d)", cfg.JunkCount)
	}
	if cfg.MaxPad < 0 || cfg.MaxPad > 256 {
		return nil, fmt.Errorf("obfs max pad must be 0..256 (got %d)", cfg.MaxPad)
	}

	encKey, macKey := DeriveSubkeys(cfg.Key)
	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, fmt.Errorf("init AES-256 cipher: %w", err)
	}
	return &Codec{
		block:     block,
		macKey:    macKey,
		junkCount: cfg.JunkCount,
		maxPad:    cfg.MaxPad,
	}, nil
}

// NewCodecFromBase64 decodes a base64 32-byte key and constructs a Codec.
func NewCodecFromBase64(keyB64 string, junkCount, maxPad int) (*Codec, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil {
		return nil, fmt.Errorf("decode obfs key: %w", err)
	}
	return NewCodec(Config{
		Key:       raw,
		JunkCount: junkCount,
		MaxPad:    maxPad,
	})
}

// DeriveSubkeys derives independent 32-byte encryption and MAC subkeys from a 32-byte master key.
func DeriveSubkeys(masterKey []byte) (encKey [32]byte, macKey [32]byte) {
	h1 := hmac.New(sha256.New, masterKey)
	h1.Write([]byte(encKeyLabel))
	copy(encKey[:], h1.Sum(nil))

	h2 := hmac.New(sha256.New, masterKey)
	h2.Write([]byte(macKeyLabel))
	copy(macKey[:], h2.Sum(nil))
	return encKey, macKey
}

// JunkCount returns the configured pre-handshake junk packet burst count.
func (c *Codec) JunkCount() int { return c.junkCount }

// MaxPad returns the configured maximum random padding length.
func (c *Codec) MaxPad() int { return c.maxPad }

// Wrap encrypts and obfuscates a raw WireGuard UDP payload with a fresh random nonce and random padding.
func (c *Codec) Wrap(plain []byte) ([]byte, error) {
	if len(plain) < MinWGPayloadSize || len(plain) > 65535 {
		return nil, fmt.Errorf("invalid WireGuard payload length %d", len(plain))
	}
	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	padLen := c.choosePadLen(len(plain))
	var pad []byte
	if padLen > 0 {
		pad = make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			return nil, fmt.Errorf("generate padding: %w", err)
		}
	}
	return c.WrapWithNonce(plain, nonce[:], pad)
}

// WrapWithNonce deterministically wraps plain with the supplied 8-byte nonce and padding slice.
// Primarily used for deterministic cross-language (Go <-> Android Kotlin) test vectors.
func (c *Codec) WrapWithNonce(plain, nonce, pad []byte) ([]byte, error) {
	if len(plain) < MinWGPayloadSize || len(plain) > 65535 {
		return nil, fmt.Errorf("invalid WireGuard payload length %d", len(plain))
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes", NonceSize)
	}

	bodyLen := LengthFieldSize + len(plain) + len(pad)
	out := make([]byte, NonceSize+bodyLen+TagSize)
	copy(out[:NonceSize], nonce)

	// Plaintext layout: [2B origLen][rawWGPayload][pad]
	pt := out[NonceSize : NonceSize+bodyLen]
	binary.BigEndian.PutUint16(pt[:LengthFieldSize], uint16(len(plain)))
	copy(pt[LengthFieldSize:LengthFieldSize+len(plain)], plain)
	if len(pad) > 0 {
		copy(pt[LengthFieldSize+len(plain):], pad)
	}

	// Encrypt in-place using AES-256-CTR with IV = nonce || 0x00*8.
	var iv [aes.BlockSize]byte
	copy(iv[:NonceSize], nonce)
	stream := cipher.NewCTR(c.block, iv[:])
	stream.XORKeyStream(pt, pt)

	// Append 4-byte truncated HMAC-SHA256 tag over (nonce || ciphertext).
	tag := c.computeTag(out[:NonceSize+bodyLen])
	copy(out[NonceSize+bodyLen:], tag[:])
	return out, nil
}

// Unwrap verifies the 4-byte MAC, decrypts the packet, strips padding, and returns the raw WireGuard payload.
func (c *Codec) Unwrap(pkt []byte) ([]byte, bool) {
	if c == nil || len(pkt) < Overhead+MinWGPayloadSize {
		return nil, false
	}
	signedEnd := len(pkt) - TagSize
	expectedTag := c.computeTag(pkt[:signedEnd])
	if !hmac.Equal(expectedTag[:], pkt[signedEnd:]) {
		return nil, false
	}

	nonce := pkt[:NonceSize]
	ct := pkt[NonceSize:signedEnd]
	pt := make([]byte, len(ct))

	var iv [aes.BlockSize]byte
	copy(iv[:NonceSize], nonce)
	stream := cipher.NewCTR(c.block, iv[:])
	stream.XORKeyStream(pt, ct)

	if len(pt) < LengthFieldSize+MinWGPayloadSize {
		return nil, false
	}
	origLen := int(binary.BigEndian.Uint16(pt[:LengthFieldSize]))
	if origLen < MinWGPayloadSize || LengthFieldSize+origLen > len(pt) {
		return nil, false
	}
	return pt[LengthFieldSize : LengthFieldSize+origLen], true
}

// MakeJunkPacket generates a random-length decoy UDP packet that will neither match raw WireGuard
// headers nor pass the Codec MAC check.
func (c *Codec) MakeJunkPacket() ([]byte, error) {
	var lenBuf [2]byte
	if _, err := rand.Read(lenBuf[:]); err != nil {
		return nil, err
	}
	n := 48 + int(binary.BigEndian.Uint16(lenBuf[:])%173) // [48, 220] bytes
	pkt := make([]byte, n)
	if _, err := rand.Read(pkt); err != nil {
		return nil, err
	}
	if IsRawWireGuardPacket(pkt) {
		pkt[1] ^= 0xA5
	}
	if c != nil && len(pkt) >= Overhead+MinWGPayloadSize {
		if _, ok := c.Unwrap(pkt); ok {
			pkt[len(pkt)-1] ^= 0xFF
		}
	}
	return pkt, nil
}

// IsRawWireGuardPacket checks whether pkt matches one of the 4 official WireGuard UDP packet formats:
//   - Type 1: Handshake Initiation (148 bytes)
//   - Type 2: Handshake Response   (92 bytes)
//   - Type 3: Cookie Reply         (64 bytes)
//   - Type 4: Transport Data       (>= 32 bytes)
// All 4 types have reserved zero bytes at offsets 1, 2, and 3.
func IsRawWireGuardPacket(pkt []byte) bool {
	if len(pkt) < MinWGPayloadSize {
		return false
	}
	if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
		return false
	}
	switch pkt[0] {
	case 1:
		return len(pkt) == 148
	case 2:
		return len(pkt) == 92
	case 3:
		return len(pkt) == 64
	case 4:
		return len(pkt) >= 32
	default:
		return false
	}
}

func (c *Codec) choosePadLen(plainLen int) int {
	if c.maxPad <= 0 {
		return 0
	}
	headroom := MaxWirePacketSize - (Overhead + plainLen)
	if headroom <= 0 {
		return 0
	}
	maxP := c.maxPad
	if maxP > headroom {
		maxP = headroom
	}
	minP := 0
	if plainLen <= 200 {
		// Always pad handshake / keepalive packets so fixed 148B/92B/64B/32B signatures disappear.
		minP = 8
		if minP > maxP {
			minP = maxP
		}
	} else if maxP > 24 {
		// Keep padding lean on large transport packets to maximize throughput.
		maxP = 24
	}
	if maxP <= minP {
		return minP
	}
	var rb [2]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return minP
	}
	span := maxP - minP + 1
	return minP + int(binary.BigEndian.Uint16(rb[:]))%span
}

func (c *Codec) computeTag(data []byte) [TagSize]byte {
	mac := hmac.New(sha256.New, c.macKey[:])
	mac.Write(data)
	sum := mac.Sum(nil)
	var tag [TagSize]byte
	copy(tag[:], sum[:TagSize])
	return tag
}

// GenerateKey returns a random 32-byte obfuscation key encoded as standard base64.
func GenerateKey() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errors.New("failed to generate random obfs key")
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}
