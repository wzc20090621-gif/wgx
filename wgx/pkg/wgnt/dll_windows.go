//go:build windows

package wgnt

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

//go:embed wireguard_amd64.dll
var embeddedWireGuardDLL []byte

// EmbeddedDriverSHA256 returns the lowercase hex SHA-256 digest of the embedded wireguard.dll.
func EmbeddedDriverSHA256() string {
	sum := sha256.Sum256(embeddedWireGuardDLL)
	return hex.EncodeToString(sum[:])
}

// EnsureDriverDLL writes the embedded wireguard.dll next to the running executable if
// missing or mismatched so that driver.CreateAdapter loads the verified binary.
func EnsureDriverDLL() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	return EnsureDriverDLLInDir(filepath.Dir(exePath))
}

// EnsureDriverDLLInDir writes the embedded wireguard.dll into dir atomically when absent or outdated.
func EnsureDriverDLLInDir(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create driver directory: %w", err)
	}
	target := filepath.Join(dir, "wireguard.dll")
	wantHash := EmbeddedDriverSHA256()

	if existing, err := os.ReadFile(target); err == nil {
		sum := sha256.Sum256(existing)
		if strings.EqualFold(hex.EncodeToString(sum[:]), wantHash) {
			return target, nil
		}
	}

	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, embeddedWireGuardDLL, 0o755); err != nil {
		return "", fmt.Errorf("write temporary wireguard.dll: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("replace wireguard.dll: %w", err)
	}
	return target, nil
}
