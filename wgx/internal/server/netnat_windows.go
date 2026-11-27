//go:build windows

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var validNetNatName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type psNetNatEntry struct {
	Name                           string `json:"Name"`
	InternalIPInterfaceAddressPrefix string `json:"InternalIPInterfaceAddressPrefix"`
}

// WindowsNetNatManager inspects and idempotently provisions Windows NetNat for the server VPN subnet.
// It never deletes or modifies an existing NetNat owned by another configuration (for safe coexistence).
type WindowsNetNatManager struct {
	logs *LogBuffer
}

// NewWindowsNetNatManager returns a NetNatManager backed by PowerShell Get-NetNat/New-NetNat.
func NewWindowsNetNatManager(logs *LogBuffer) *WindowsNetNatManager {
	return &WindowsNetNatManager{logs: logs}
}

// Status queries existing Windows NetNat entries without mutating system configuration.
func (m *WindowsNetNatManager) Status(natName, subnet string) NetNatStatus {
	checkedAt := time.Now().UTC()
	st := NetNatStatus{
		Supported: true,
		Name:      natName,
		Subnet:    subnet,
		CheckedAt: checkedAt,
	}

	targetPrefix, err := netip.ParsePrefix(strings.TrimSpace(subnet))
	if err != nil {
		st.Message = fmt.Sprintf("invalid subnet %q: %v", subnet, err)
		return st
	}
	targetPrefix = targetPrefix.Masked()
	st.Subnet = targetPrefix.String()

	entries, err := listNetNats()
	if err != nil {
		st.Supported = false
		st.Message = fmt.Sprintf("Get-NetNat failed: %v", err)
		return st
	}

	return classifyNetNatEntries(natName, targetPrefix, entries, checkedAt)
}

func classifyNetNatEntries(natName string, targetPrefix netip.Prefix, entries []psNetNatEntry, checkedAt time.Time) NetNatStatus {
	targetPrefix = targetPrefix.Masked()
	st := NetNatStatus{
		Supported: true,
		Name:      natName,
		Subnet:    targetPrefix.String(),
		CheckedAt: checkedAt,
	}

	if len(entries) == 0 {
		st.Message = "No Windows NetNat rule configured yet"
		return st
	}

	for _, e := range entries {
		ep, pErr := netip.ParsePrefix(strings.TrimSpace(e.InternalIPInterfaceAddressPrefix))
		if pErr == nil {
			ep = ep.Masked()
			// Windows WinNAT requires InternalIPInterfaceAddressPrefix to match the adapter subnet
			// exactly; wider supernets such as /22 will not translate /24 WireGuard adapters.
			if ep == targetPrefix {
				st.Active = true
				st.ExistingName = e.Name
				st.ExistingPrefix = ep.String()
				st.Message = fmt.Sprintf("Active (%s -> %s)", e.Name, ep.String())
				return st
			}
		}
	}

	st.Conflict = true
	st.ExistingName = entries[0].Name
	st.ExistingPrefix = entries[0].InternalIPInterfaceAddressPrefix
	st.Message = fmt.Sprintf("Existing NetNat %q (%s) does not exactly match %s; left untouched for coexistence",
		entries[0].Name, entries[0].InternalIPInterfaceAddressPrefix, targetPrefix.String())
	return st
}

// Ensure creates a Windows NetNat rule for subnet only when no NetNat rule currently exists on the host.
func (m *WindowsNetNatManager) Ensure(natName, subnet string) NetNatStatus {
	st := m.Status(natName, subnet)
	if !st.Supported || st.Active || st.Conflict {
		return st
	}

	if !validNetNatName.MatchString(natName) {
		st.Message = fmt.Sprintf("invalid NetNat name %q", natName)
		return st
	}
	prefix, err := netip.ParsePrefix(st.Subnet)
	if err != nil {
		st.Message = fmt.Sprintf("invalid subnet %q: %v", st.Subnet, err)
		return st
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	psCmd := fmt.Sprintf(
		"New-NetNat -Name '%s' -InternalIPInterfaceAddressPrefix '%s' | Out-Null",
		natName, prefix.Masked().String(),
	)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psCmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		st.Message = fmt.Sprintf("New-NetNat failed: %v (%s)", err, strings.TrimSpace(string(out)))
		if m.logs != nil {
			m.logs.Warn("netnat", "%s", st.Message)
		}
		return st
	}

	if m.logs != nil {
		m.logs.Info("netnat", "created Windows NetNat %q for %s", natName, prefix.Masked())
	}
	return m.Status(natName, subnet)
}

func listNetNats() ([]psNetNatEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		"$n = Get-NetNat -ErrorAction Stop; if ($null -eq $n) { '[]' } else { @($n | Select-Object Name,InternalIPInterfaceAddressPrefix) | ConvertTo-Json -Compress }",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var single psNetNatEntry
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("decode Get-NetNat object: %w", err)
		}
		return []psNetNatEntry{single}, nil
	}
	var many []psNetNatEntry
	if err := json.Unmarshal([]byte(trimmed), &many); err != nil {
		return nil, fmt.Errorf("decode Get-NetNat array: %w", err)
	}
	return many, nil
}

// EnsureFirewallRules ensures dedicated WGX-Server-UDP and WGX-Server-HTTPS Windows Firewall rules exist
// without altering any unrelated firewall rules. Errors are logged and non-fatal.
func EnsureFirewallRules(portStart, portEnd uint16, rvListenAddr string, logs *LogBuffer) {
	if portStart > 0 && portEnd >= portStart {
		portRange := fmt.Sprintf("%d-%d", portStart, portEnd)
		ensureSingleFirewallRule("WGX-Server-UDP", "UDP", portRange, logs)
	}

	_, portStr, err := net.SplitHostPort(strings.TrimSpace(rvListenAddr))
	if err == nil {
		if port, parseErr := strconv.ParseUint(portStr, 10, 16); parseErr == nil && port > 0 {
			ensureSingleFirewallRule("WGX-Server-HTTPS", "TCP", strconv.FormatUint(port, 10), logs)
		}
	}
}

func ensureSingleFirewallRule(ruleName, protoName, localPortSpec string, logs *LogBuffer) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	_ = exec.CommandContext(ctx, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()

	cmd := exec.CommandContext(
		ctx,
		"netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleName,
		"dir=in",
		"action=allow",
		"protocol="+protoName,
		"localport="+localPortSpec,
		"profile=any",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		if logs != nil {
			logs.Warn("firewall", "update rule %s (%s %s) failed: %v (%s)",
				ruleName, protoName, localPortSpec, err, strings.TrimSpace(string(out)))
		}
		return
	}
	if logs != nil {
		logs.Info("firewall", "ensured inbound rule %s (%s %s)", ruleName, protoName, localPortSpec)
	}
}
