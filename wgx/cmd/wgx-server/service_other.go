//go:build !windows

package main

import "errors"

func isWindowsService() bool { return false }

func runWindowsService(_ string) error {
	return errors.New("Windows service mode is only supported on Windows")
}

func installWindowsService(_ string) error {
	return errors.New("Windows service installation is only supported on Windows")
}

func uninstallWindowsService() error {
	return errors.New("Windows service uninstallation is only supported on Windows")
}
