package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"wgx/pkg/proto"
	"wgx/pkg/wgnt"
)

func pickFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("pickFreeUDPPort: %v", err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	_ = pc.Close()
	return port
}

// wireguardEchoExit wraps a real wireguard-go device acting as Hop 2's exit tunnel backend
// so we can run true end-to-end encrypted dual-hop tests without root/kernel drivers.
type wireguardEchoExit struct {
	tun *memTunDevice
	dev *device.Device
}

func newWireGuardEchoExit(t *testing.T, cfg wgnt.DeviceConfig) *wireguardEchoExit {
	t.Helper()
	ex := &wireguardEchoExit{}
	ex.tun = newMemTunDevice("wgx_test_hop2", 1420, func(pkt []byte) {
		if reply := buildTestUDPEchoReply(pkt); reply != nil {
			ex.tun.Enqueue(reply)
		}
	})
	ex.dev = device.NewDevice(ex.tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := ex.dev.IpcSet(encodeDeviceConfigUAPI(cfg)); err != nil {
		ex.dev.Close()
		t.Fatalf("hop2 IpcSet: %v", err)
	}
	if err := ex.dev.Up(); err != nil {
		ex.dev.Close()
		t.Fatalf("hop2 Up: %v", err)
	}
	return ex
}

func (e *wireguardEchoExit) ApplyConfig(cfg wgnt.DeviceConfig) error {
	return e.dev.IpcSet(encodeDeviceConfigUAPI(cfg))
}

func (e *wireguardEchoExit) UpdateListenPort(port uint16) error {
	return e.dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port))
}

func (e *wireguardEchoExit) Status() (wgnt.DeviceStatus, error) {
	raw, err := e.dev.IpcGet()
	if err != nil {
		return wgnt.DeviceStatus{}, err
	}
	return parseDeviceStatusUAPI(raw), nil
}

func (e *wireguardEchoExit) Close() error {
	e.dev.Close()
	return nil
}

func buildTestUDPEchoReply(pkt []byte) []byte {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+8 || totalLen > len(pkt) {
		return nil
	}
	payload := append([]byte("echo:"), pkt[ihl+8:totalLen]...)
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])

	var origSrc, origDst [4]byte
	copy(origSrc[:], pkt[12:16])
	copy(origDst[:], pkt[16:20])

	return makeIPv4UDPPacket(origDst, origSrc, dstPort, srcPort, payload)
}

func makeIPv4UDPPacket(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	l4Len := 8 + len(payload)
	pkt := make([]byte, 20+l4Len)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], testIPv4Csum(pkt[:20]))

	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(l4Len))
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[26:28], testUDPCsum(src, dst, pkt[20:]))
	return pkt
}

func makeIPv4ICMPEchoRequest(src, dst [4]byte, id, seq uint16, payload []byte) []byte {
	l4Len := 8 + len(payload)
	pkt := make([]byte, 20+l4Len)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 1
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], testIPv4Csum(pkt[:20]))

	pkt[20] = 8 // Echo Request
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	copy(pkt[28:], payload)
	binary.BigEndian.PutUint16(pkt[22:24], testBytesCsum(pkt[20:]))
	return pkt
}

func testIPv4Csum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func testBytesCsum(b []byte) uint16 {
	var sum uint32
	i := 0
	for i+1 < len(b) {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
	}
	if i < len(b) {
		sum += uint32(b[i]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func testUDPCsum(src, dst [4]byte, udp []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += 17
	sum += uint32(len(udp))
	i := 0
	for i+1 < len(udp) {
		if i != 6 {
			sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
		}
		i += 2
	}
	if i < len(udp) {
		sum += uint32(udp[i]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	c := ^uint16(sum)
	if c == 0 {
		return 0xffff
	}
	return c
}

func TestUpstreamStateStoreAndWebAPILifecycle(t *testing.T) {
	// Build a Hop 2 pairing URI from an independent server state.
	hop2Store, _, err := OpenStateStore(filepath.Join(t.TempDir(), stateFileName))
	if err != nil {
		t.Fatalf("open hop2 store: %v", err)
	}
	_, _ = hop2Store.Update(func(st *ServerState) error {
		st.PublicEndpoint = "203.0.113.20"
		st.RendezvousListenAddr = ":443"
		return nil
	})
	hop2Peer, err := hop2Store.AddPeer("hop1-relay", true)
	if err != nil {
		t.Fatalf("hop2 AddPeer: %v", err)
	}
	hop2Payload, err := hop2Store.BuildPairingPayload(hop2Peer.ID, []string{"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, PairingOptions{})
	if err != nil {
		t.Fatalf("hop2 BuildPairingPayload: %v", err)
	}
	hop2URI, err := proto.EncodePairing(hop2Payload)
	if err != nil {
		t.Fatalf("EncodePairing: %v", err)
	}

	// Start Hop 1 Runtime in --no-tunnel mode to verify Web API & secret redaction cleanly.
	rt, err := NewRuntime(RuntimeOptions{
		DataDir:                  t.TempDir(),
		NoTunnel:                 true,
		EndpointOverride:         "198.51.100.10",
		RendezvousListenOverride: "127.0.0.1:0",
		WebListenOverride:        "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Stop(context.Background())

	// Self-loop check: importing Hop 1's own pairing URI must be rejected!
	selfPeer, err := rt.Store().AddPeer("self-test", true)
	if err != nil {
		t.Fatalf("AddPeer self: %v", err)
	}
	selfPayload, err := rt.Store().BuildPairingPayload(selfPeer.ID, rt.TLSManager().ActivePins(), PairingOptions{})
	if err != nil {
		t.Fatalf("BuildPairingPayload self: %v", err)
	}
	selfURI, _ := proto.EncodePairing(selfPayload)
	if _, err := rt.Store().ImportUpstreamURI(selfURI, true, 1380, nil); err == nil {
		t.Fatal("expected self-loop upstream import to be rejected")
	}

	// Exercise Web API endpoints via httptest with Admin Token auth.
	ts := httptest.NewServer(rt.web.Handler())
	defer ts.Close()
	token := rt.AdminToken()

	doReq := func(method, path string, body any) (*http.Response, []byte) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("X-WGX-Token", token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}

	// 1. Import Hop 2 URI via API
	resp, raw := doReq(http.MethodPost, "/api/upstream/import", map[string]any{
		"uri":             hop2URI,
		"enable":          true,
		"mtu":             1360,
		"allowPeerToPeer": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/upstream/import status=%d body=%s", resp.StatusCode, string(raw))
	}
	// Secret redaction check: client private key & PSK MUST NEVER appear in API JSON.
	if strings.Contains(string(raw), hop2Peer.PrivateKey) || strings.Contains(string(raw), hop2Peer.PresharedKey) {
		t.Fatal("upstream API leaked clientPrivateKey or presharedKey!")
	}

	var upView UpstreamStatusSnapshot
	if err := json.Unmarshal(raw, &upView); err != nil {
		t.Fatalf("decode upstream view: %v", err)
	}
	if !upView.Configured || !upView.Enabled || upView.MTU != 1360 || !upView.AllowPeerToPeer || upView.Endpoint != "203.0.113.20" {
		t.Fatalf("unexpected upstream snapshot: %+v", upView)
	}

	// 2. Verify /api/status reports serverMode="chained"
	resp, raw = doReq(http.MethodGet, "/api/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status status=%d", resp.StatusCode)
	}
	var statusObj map[string]any
	_ = json.Unmarshal(raw, &statusObj)
	if statusObj["serverMode"] != "chained" {
		t.Fatalf("serverMode = %v, want chained", statusObj["serverMode"])
	}

	// 3. Toggle disabled -> direct
	resp, raw = doReq(http.MethodPost, "/api/upstream/toggle", map[string]any{"enabled": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("toggle false status=%d body=%s", resp.StatusCode, string(raw))
	}
	if rt.ServerMode() != "direct" {
		t.Fatalf("ServerMode = %q, want direct", rt.ServerMode())
	}

	// 4. Update MTU & P2P settings
	resp, raw = doReq(http.MethodPost, "/api/upstream/settings", map[string]any{"mtu": 1340, "allowPeerToPeer": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings status=%d body=%s", resp.StatusCode, string(raw))
	}
	if rt.Store().Snapshot().Upstream.MTU != 1340 || rt.Store().Snapshot().Upstream.AllowPeerToPeer {
		t.Fatalf("updated settings not persisted: %+v", rt.Store().Snapshot().Upstream)
	}

	// 5. Clear upstream profile
	resp, _ = doReq(http.MethodDelete, "/api/upstream", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/upstream status=%d", resp.StatusCode)
	}
	if rt.Store().Snapshot().Upstream.Profile != nil || rt.Store().Snapshot().Upstream.Enabled {
		t.Fatalf("upstream not cleared: %+v", rt.Store().Snapshot().Upstream)
	}
}

func TestDualHopEndToEndTrafficAndIndependentPortRotation(t *testing.T) {
	// -------------------------------------------------------------------------
	// 1. Start Hop 2 (Exit Server) on 127.0.0.1 with REAL wireguard-go + HTTPS rendezvous.
	//    Note: BOTH Hop 1 and Hop 2 intentionally use default subnet 10.254.0.0/24
	//    to prove our in-process L3 NAT handles identical subnets without conflict!
	// -------------------------------------------------------------------------
	hop2Port1 := pickFreeUDPPort(t)
	hop2Port2 := pickFreeUDPPort(t)
	for hop2Port2 == hop2Port1 {
		hop2Port2 = pickFreeUDPPort(t)
	}
	hop2Min, hop2Max := hop2Port1, hop2Port2
	if hop2Min > hop2Max {
		hop2Min, hop2Max = hop2Max, hop2Min
	}

	hop2RT, err := NewRuntime(RuntimeOptions{
		DataDir:                  t.TempDir(),
		NoTunnel:                 true,
		EndpointOverride:         "127.0.0.1",
		RendezvousListenOverride: "127.0.0.1:0",
		WebListenOverride:        "127.0.0.1:0",
		PortChecker:              func(p uint16) bool { return p == hop2Port1 || p == hop2Port2 },
	})
	if err != nil {
		t.Fatalf("hop2 NewRuntime: %v", err)
	}
	defer hop2RT.Stop(context.Background())

	if _, err := hop2RT.Store().Update(func(st *ServerState) error {
		st.CurrentPort = hop2Port1
		st.PortPoolStart = hop2Min
		st.PortPoolEnd = hop2Max
		st.RotationCooldownSec = 0
		st.PerPeerCooldownSec = 0
		st.ActiveGateEnabled = false
		return nil
	}); err != nil {
		t.Fatalf("hop2 store update: %v", err)
	}
	hop2Peer, err := hop2RT.Store().AddPeer("hop1-relay", true)
	if err != nil {
		t.Fatalf("hop2 AddPeer: %v", err)
	}
	hop2DevCfg, err := hop2RT.Store().BuildDeviceConfig()
	if err != nil {
		t.Fatalf("hop2 BuildDeviceConfig: %v", err)
	}
	hop2Exit := newWireGuardEchoExit(t, hop2DevCfg)
	defer hop2Exit.Close()
	hop2RT.tunnel.Replace(hop2Exit)

	if err := hop2RT.Start(context.Background()); err != nil {
		t.Fatalf("hop2 Start: %v", err)
	}
	if _, err := hop2RT.Store().Update(func(st *ServerState) error {
		st.RendezvousPublicURL = "https://" + hop2RT.RendezvousAddr() + "/"
		return nil
	}); err != nil {
		t.Fatalf("hop2 set rv url: %v", err)
	}

	hop2Payload, err := hop2RT.Store().BuildPairingPayload(hop2Peer.ID, hop2RT.TLSManager().ActivePins(), PairingOptions{})
	if err != nil {
		t.Fatalf("hop2 BuildPairingPayload: %v", err)
	}
	hop2URI, err := proto.EncodePairing(hop2Payload)
	if err != nil {
		t.Fatalf("hop2 EncodePairing: %v", err)
	}

	// -------------------------------------------------------------------------
	// 2. Start Hop 1 (Chained Dual-WGX Server) importing Hop 2's wgx://v1/... URI!
	// -------------------------------------------------------------------------
	hop1Port1 := pickFreeUDPPort(t)
	hop1Port2 := pickFreeUDPPort(t)
	for hop1Port2 == hop1Port1 || hop1Port2 == hop2Port1 || hop1Port2 == hop2Port2 {
		hop1Port2 = pickFreeUDPPort(t)
	}
	hop1Min, hop1Max := hop1Port1, hop1Port2
	if hop1Min > hop1Max {
		hop1Min, hop1Max = hop1Max, hop1Min
	}

	hop1Dir := t.TempDir()
	hop1SeedStore, _, err := OpenStateStore(filepath.Join(hop1Dir, stateFileName))
	if err != nil {
		t.Fatalf("hop1 seed store: %v", err)
	}
	if _, err := hop1SeedStore.Update(func(st *ServerState) error {
		st.PublicEndpoint = "127.0.0.1"
		st.CurrentPort = hop1Port1
		st.PortPoolStart = hop1Min
		st.PortPoolEnd = hop1Max
		st.RotationCooldownSec = 0
		st.PerPeerCooldownSec = 0
		st.ActiveGateEnabled = false
		return nil
	}); err != nil {
		t.Fatalf("hop1 seed update: %v", err)
	}
	clientPeer, err := hop1SeedStore.AddPeer("unmodified-client", true)
	if err != nil {
		t.Fatalf("hop1 AddPeer client: %v", err)
	}
	if _, err := hop1SeedStore.ImportUpstreamURI(hop2URI, true, 1380, nil); err != nil {
		t.Fatalf("hop1 ImportUpstreamURI: %v", err)
	}

	hop1RT, err := NewRuntime(RuntimeOptions{
		DataDir:                  hop1Dir,
		NoTunnel:                 false, // Real ChainedTunnelBackend (works on Linux & Windows with zero drivers!)
		RendezvousListenOverride: "127.0.0.1:0",
		WebListenOverride:        "127.0.0.1:0",
		PortChecker:              func(p uint16) bool { return p == hop1Port1 || p == hop1Port2 },
		UpstreamTiming: UpstreamRendezvousTiming{
			TickInterval:   200 * time.Millisecond,
			UnhealthyAfter: 2 * time.Second,
			StartupGrace:   2 * time.Second,
			RefreshGap:     10 * time.Second,
			MinReportGap:   200 * time.Millisecond,
			BaseBackoff:    200 * time.Millisecond,
			MaxBackoff:     1 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("hop1 NewRuntime: %v", err)
	}
	defer hop1RT.Stop(context.Background())

	if err := hop1RT.Start(context.Background()); err != nil {
		t.Fatalf("hop1 Start: %v", err)
	}
	if _, err := hop1RT.Store().Update(func(st *ServerState) error {
		st.RendezvousPublicURL = "https://" + hop1RT.RendezvousAddr() + "/"
		return nil
	}); err != nil {
		t.Fatalf("hop1 set rv url: %v", err)
	}

	hop1Payload, err := hop1RT.Store().BuildPairingPayload(clientPeer.ID, hop1RT.TLSManager().ActivePins(), PairingOptions{})
	if err != nil {
		t.Fatalf("hop1 BuildPairingPayload: %v", err)
	}
	hop1URI, err := proto.EncodePairing(hop1Payload)
	if err != nil {
		t.Fatalf("hop1 EncodePairing: %v", err)
	}

	// -------------------------------------------------------------------------
	// 3. Spin up an unmodified WGX client using ONLY Hop 1's standard wgx://v1/... URI!
	// -------------------------------------------------------------------------
	decodedClientProfile, err := proto.DecodePairing(hop1URI)
	if err != nil {
		t.Fatalf("client DecodePairing: %v", err)
	}
	cPriv, _ := proto.ParseKeyBase64(decodedClientProfile.ClientPrivateKey)
	h1Pub, _ := proto.ParseKeyBase64(decodedClientProfile.ServerPublicKey)
	cPSK, _ := proto.ParseKeyBase64(decodedClientProfile.PresharedKey)
	clientIP := netip.MustParsePrefix(decodedClientProfile.ClientIP).Addr().As4()

	clientRecvCh := make(chan []byte, 64)
	clientTun := newMemTunDevice("wgx_test_client", 1420, func(pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		select {
		case clientRecvCh <- cp:
		default:
		}
	})
	clientDev := device.NewDevice(clientTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer clientDev.Close()

	clientUAPI := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=127.0.0.1:%d\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\n",
		hex.EncodeToString(cPriv[:]),
		hex.EncodeToString(h1Pub[:]),
		hex.EncodeToString(cPSK[:]),
		decodedClientProfile.Port,
	)
	if err := clientDev.IpcSet(clientUAPI); err != nil {
		t.Fatalf("client IpcSet: %v", err)
	}
	if err := clientDev.Up(); err != nil {
		t.Fatalf("client Up: %v", err)
	}

	sendAndExpectUDP := func(sport uint16, msg string) {
		t.Helper()
		extIP := [4]byte{8, 8, 8, 8}
		wantPayload := "echo:" + msg
		deadline := time.Now().Add(8 * time.Second)

		for time.Now().Before(deadline) {
			clientTun.Enqueue(makeIPv4UDPPacket(clientIP, extIP, sport, 5353, []byte(msg)))
			timer := time.NewTimer(250 * time.Millisecond)
			for {
				select {
				case pkt := <-clientRecvCh:
					if len(pkt) >= 28 && pkt[9] == 17 &&
						binary.BigEndian.Uint16(pkt[20:22]) == 5353 &&
						binary.BigEndian.Uint16(pkt[22:24]) == sport &&
						string(pkt[28:]) == wantPayload {
						timer.Stop()
						return
					}
				case <-timer.C:
					goto retry
				}
			}
		retry:
		}
		t.Fatalf("timed out waiting for dual-hop UDP echo %q on client port %d", wantPayload, sport)
	}

	// Step A: Ping Hop 1 virtual gateway (10.254.0.1)
	{
		gwIP := [4]byte{10, 254, 0, 1}
		deadline := time.Now().Add(5 * time.Second)
		gotGW := false
		for time.Now().Before(deadline) && !gotGW {
			clientTun.Enqueue(makeIPv4ICMPEchoRequest(clientIP, gwIP, 0x4242, 1, []byte("gw")))
			select {
			case pkt := <-clientRecvCh:
				if len(pkt) >= 28 && pkt[9] == 1 && pkt[20] == 0 && binary.BigEndian.Uint16(pkt[24:26]) == 0x4242 {
					gotGW = true
				}
			case <-time.After(200 * time.Millisecond):
			}
		}
		if !gotGW {
			t.Fatal("timed out waiting for Hop 1 virtual gateway ICMP Echo Reply")
		}
	}

	// Step B: Real end-to-end encrypted dual-hop UDP packet: Client -> Hop 1 -> Hop 2 -> Hop 1 -> Client!
	sendAndExpectUDP(40100, "phase1-dual-hop-ok")

	upStat := hop1RT.UpstreamStatus()
	if !upStat.Active || !upStat.Connected {
		t.Fatalf("expected Hop 1 upstream connected, got %+v", upStat)
	}
	if upStat.NAT.UpPackets == 0 || upStat.NAT.DownPackets == 0 {
		t.Fatalf("expected non-zero L3 NAT counters, got %+v", upStat.NAT)
	}

	// Step C: Rotate Hop 2 UDP port independently! Client does NOTHING; Hop 1 syncs Hop 2's new port via 443!
	oldH2, newH2, epH2, err := hop2RT.Rendezvous().ForceRotate("test-hop2-rotate")
	if err != nil {
		t.Fatalf("hop2 ForceRotate: %v", err)
	}
	if newH2 == oldH2 {
		t.Fatalf("hop2 port did not rotate: %d -> %d", oldH2, newH2)
	}
	syncRes, err := hop1RT.SyncUpstream(context.Background())
	if err != nil {
		t.Fatalf("hop1 SyncUpstream after Hop 2 rotation: %v", err)
	}
	if syncRes.Port != newH2 || syncRes.Epoch != epH2 {
		t.Fatalf("hop1 synced port=%d epoch=%d, want port=%d epoch=%d", syncRes.Port, syncRes.Epoch, newH2, epH2)
	}
	// Verify traffic still traverses BOTH hops seamlessly without touching the client!
	sendAndExpectUDP(40101, "phase2-after-hop2-rotate")

	// Step D: Rotate Hop 1 UDP port independently! Hop 1 <-> Hop 2 stays untouched; Client aligns via Hop 1's 443!
	oldH1, newH1, _, err := hop1RT.Rendezvous().ForceRotate("test-hop1-rotate")
	if err != nil {
		t.Fatalf("hop1 ForceRotate: %v", err)
	}
	if newH1 == oldH1 {
		t.Fatalf("hop1 port did not rotate: %d -> %d", oldH1, newH1)
	}
	clientRV, err := newUpstreamRendezvousClient(decodedClientProfile, UpstreamRendezvousTiming{})
	if err != nil {
		t.Fatalf("client rendezvous init: %v", err)
	}
	cRes, err := clientRV.Lookup(context.Background(), 4*time.Second)
	if err != nil || cRes.Port != newH1 {
		t.Fatalf("client lookup on Hop 1 after rotation: res=%+v err=%v (want port %d)", cRes, err, newH1)
	}
	if err := clientDev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=127.0.0.1:%d\n", hex.EncodeToString(h1Pub[:]), cRes.Port)); err != nil {
		t.Fatalf("client update endpoint: %v", err)
	}
	sendAndExpectUDP(40102, "phase3-after-hop1-rotate")
}
