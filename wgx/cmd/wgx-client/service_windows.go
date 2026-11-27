//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"wgx/internal/client"
	"wgx/pkg/wgnt"
)

const clientServiceName = "WgxClient"

func isWindowsService() bool {
	inSvc, err := svc.IsWindowsService()
	return err == nil && inSvc
}

type wgClientService struct {
	dataDir string
}

func (s *wgClientService) Execute(args []string, req <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	rt, err := client.NewRuntime(client.ControllerOptions{DataDir: s.dataDir})
	if err != nil {
		return true, 1
	}
	if err := rt.Start(context.Background()); err != nil {
		_ = rt.Stop(context.Background())
		return true, 2
	}

	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	defer func() {
		changes <- svc.Status{State: svc.StopPending}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = rt.Stop(ctx)
		cancel()
	}()

	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			return false, 0
		}
	}
	return false, 0
}

func runWindowsService(dataDir string) error {
	return svc.Run(clientServiceName, &wgClientService{dataDir: dataDir})
}

func installWindowsService(dataDir string) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	if _, err := wgnt.EnsureDriverDLLInDir(filepath.Dir(exePath)); err != nil {
		return fmt.Errorf("stage wireguard.dll: %w", err)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect service manager: %w", err)
	}
	defer m.Disconnect()

	if existing, openErr := m.OpenService(clientServiceName); openErr == nil {
		_ = existing.Close()
		return fmt.Errorf("service %q already exists (run 'service uninstall' first)", clientServiceName)
	}

	cfg := mgr.Config{
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		DisplayName:  "WGX WireGuard Client Service",
		Description:  "Manages WGX WireGuardNT client tunnel, Safe Connect, dynamic routing, and local Web UI (starts on boot in standby/disconnected mode).",
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
	s, err := m.CreateService(clientServiceName, exePath, cfg, "service", "run", "-data", dataDir)
	if err != nil {
		return fmt.Errorf("create service %q: %w", clientServiceName, err)
	}
	defer s.Close()

	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(recovery, 86400); err != nil {
		return fmt.Errorf("configure service recovery actions: %w", err)
	}

	fmt.Printf("Installed service %q successfully (data=%s).\nStart service: sc.exe start %s\nTray companion: %q tray -data %q\n",
		clientServiceName, dataDir, clientServiceName, exePath, dataDir)
	return nil
}

func uninstallWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(clientServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			fmt.Printf("Service %q is not installed.\n", clientServiceName)
			return nil
		}
		return fmt.Errorf("open service %q: %w", clientServiceName, err)
	}
	defer s.Close()

	if st, qErr := s.Query(); qErr == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			cur, qErr := s.Query()
			if qErr != nil || cur.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service %q: %w", clientServiceName, err)
	}
	fmt.Printf("Uninstalled service %q successfully.\n", clientServiceName)
	return nil
}
