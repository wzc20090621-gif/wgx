//go:build windows

package wgnt

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/windows/driver"

	"wgx/pkg/proto"
)

func TestEmbeddedDriverDLL(t *testing.T) {
	if len(embeddedWireGuardDLL) < 100*1024 {
		t.Fatalf("embedded wireguard_amd64.dll unexpectedly small: %d bytes", len(embeddedWireGuardDLL))
	}
	hash := EmbeddedDriverSHA256()
	if len(hash) != 64 {
		t.Fatalf("EmbeddedDriverSHA256 len = %d, want 64", len(hash))
	}

	dir := t.TempDir()
	path, err := EnsureDriverDLLInDir(dir)
	if err != nil {
		t.Fatalf("EnsureDriverDLLInDir: %v", err)
	}
	if filepath.Base(path) != "wireguard.dll" {
		t.Fatalf("unexpected dll filename %q", path)
	}
	// Corrupted DLL is overwritten automatically.
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := EnsureDriverDLLInDir(dir); err != nil {
		t.Fatalf("EnsureDriverDLLInDir(repair): %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if len(data) != len(embeddedWireGuardDLL) {
		t.Fatalf("repaired dll len = %d, want %d", len(data), len(embeddedWireGuardDLL))
	}
}

func TestBuildAndParseDriverConfigs(t *testing.T) {
	priv, _ := proto.GeneratePrivateKey()
	peerPriv, _ := proto.GeneratePrivateKey()
	peerPub, _ := peerPriv.PublicKey()
	psk, _ := proto.GeneratePresharedKey()
	ep := netip.MustParseAddrPort("203.0.113.10:22345")

	cfg := DeviceConfig{
		PrivateKey: priv,
		ListenPort: 22345,
		Peers: []PeerConfig{{
			PublicKey:           peerPub,
			PresharedKey:        psk,
			Endpoint:            &ep,
			PersistentKeepalive: 25,
			AllowedIPs: []netip.Prefix{
				netip.MustParsePrefix("10.254.0.2/32"),
				netip.MustParsePrefix("192.168.50.0/24"),
			},
		}},
	}

	iface, size := BuildDriverConfig(cfg)
	if iface == nil || size == 0 {
		t.Fatal("BuildDriverConfig returned empty block")
	}
	defer runtime.KeepAlive(iface)

	if iface.Flags&(driver.InterfaceHasPrivateKey|driver.InterfaceHasListenPort|driver.InterfaceReplacePeers) == 0 {
		t.Fatalf("unexpected interface flags: %v", iface.Flags)
	}

	status := ParseDeviceStatus(iface)
	if status.ListenPort != 22345 {
		t.Fatalf("ListenPort = %d, want 22345", status.ListenPort)
	}
	if len(status.Peers) != 1 {
		t.Fatalf("peer count = %d, want 1", len(status.Peers))
	}
	p := status.Peers[0]
	if !p.PublicKey.Equal(peerPub) {
		t.Fatal("peer public key mismatch")
	}
	if !p.HasPresharedKey {
		t.Fatal("expected HasPresharedKey = true")
	}
	if !p.HasEndpoint || p.Endpoint != ep {
		t.Fatalf("Endpoint = (%v, %v), want %v", p.HasEndpoint, p.Endpoint, ep)
	}
	if p.PersistentKeepalive != 25 {
		t.Fatalf("PersistentKeepalive = %d, want 25", p.PersistentKeepalive)
	}
	if len(p.AllowedIPs) != 2 || p.AllowedIPs[0] != netip.MustParsePrefix("10.254.0.2/32") || p.AllowedIPs[1] != netip.MustParsePrefix("192.168.50.0/24") {
		t.Fatalf("AllowedIPs = %v", p.AllowedIPs)
	}

	// Listen port update only sets InterfaceHasListenPort (never InterfaceReplacePeers).
	lpIface, lpSize := BuildListenPortUpdate(22999)
	if lpIface == nil || lpSize == 0 {
		t.Fatal("BuildListenPortUpdate empty")
	}
	defer runtime.KeepAlive(lpIface)
	if lpIface.Flags != driver.InterfaceHasListenPort || lpIface.ListenPort != 22999 || lpIface.PeerCount != 0 {
		t.Fatalf("unexpected listen port update: flags=%v port=%d peers=%d", lpIface.Flags, lpIface.ListenPort, lpIface.PeerCount)
	}

	// Peer endpoint update sets PeerUpdateOnly.
	newEP := netip.MustParseAddrPort("203.0.113.10:22888")
	one := uint16(1)
	epIface, epSize := BuildPeerEndpointUpdate(peerPub, &newEP, &one)
	if epIface == nil || epSize == 0 {
		t.Fatal("BuildPeerEndpointUpdate empty")
	}
	defer runtime.KeepAlive(epIface)
	if epIface.Flags != 0 || epIface.PeerCount != 1 {
		t.Fatalf("unexpected interface header for peer update: flags=%v peers=%d", epIface.Flags, epIface.PeerCount)
	}
	epPeer := epIface.FirstPeer()
	wantFlags := driver.PeerHasPublicKey | driver.PeerUpdateOnly | driver.PeerHasEndpoint | driver.PeerHasPersistentKeepalive
	if epPeer.Flags != wantFlags {
		t.Fatalf("peer update flags = %v, want %v", epPeer.Flags, wantFlags)
	}
	epStatus := ParseDeviceStatus(epIface)
	if len(epStatus.Peers) != 1 || epStatus.Peers[0].Endpoint != newEP || epStatus.Peers[0].PersistentKeepalive != 1 {
		t.Fatalf("parsed peer update mismatch: %+v", epStatus.Peers)
	}
}

func TestFiletimeToTime(t *testing.T) {
	if _, ok := filetimeToTime(0); ok {
		t.Fatal("expected 0 FILETIME to return ok=false")
	}
	want := time.Date(2026, 11, 23, 12, 34, 56, 789000000, time.UTC)
	ticks := windowsToUnixEpochTicks + uint64(want.Unix())*ticksPerSecond + uint64(want.Nanosecond()/100)
	got, ok := filetimeToTime(ticks)
	if !ok {
		t.Fatal("expected valid FILETIME conversion")
	}
	if !got.Equal(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
