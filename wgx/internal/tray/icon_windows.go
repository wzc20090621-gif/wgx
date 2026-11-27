//go:build windows

package tray

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCreateIconFromResourceEx = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon              = user32.NewProc("DestroyIcon")
	procGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
)

const (
	smCxSmIcon   = 49
	iconFmtVer   = 0x00030000
	lrDefaultCol = 0x00000000
)

func preferredTrayIconSize() int {
	val, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	sz := int(int32(val))
	if sz <= 0 {
		return 32
	}
	if sz < 16 {
		return 16
	}
	if sz > 64 {
		return 64
	}
	return sz
}

// CreateStateHICON renders an anti-aliased shield icon for state and returns an HICON handle.
// Callers must destroy the returned handle with DestroyIconHandle when done.
func CreateStateHICON(size int, state IconState) (windows.Handle, error) {
	if size < 16 {
		size = 16
	}
	// Ensure user32.dll is initialized before creating icon resources.
	if err := user32.Load(); err != nil {
		return 0, fmt.Errorf("load user32.dll: %w", err)
	}

	raw, err := EncodeStateIconPNG(size, state)
	if err != nil {
		return 0, err
	}

	hIcon, _, iconErr := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		1, // fIcon = TRUE
		iconFmtVer,
		uintptr(size),
		uintptr(size),
		lrDefaultCol,
	)
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconFromResourceEx failed: %w", iconErr)
	}
	return windows.Handle(hIcon), nil
}

// DestroyIconHandle frees an HICON created by CreateStateHICON.
func DestroyIconHandle(h windows.Handle) {
	if h != 0 {
		procDestroyIcon.Call(uintptr(h))
	}
}
