package obfs

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"
)

func makeFakeWGPacket(msgType byte, length int) []byte {
	pkt := make([]byte, length)
	pkt[0] = msgType
	pkt[1] = 0
	pkt[2] = 0
	pkt[3] = 0
	for i := 4; i < length; i++ {
		pkt[i] = byte((i*31 + int(msgType)*7) & 0xFF)
	}
	return pkt
}

func TestCodecRoundTripAndAntiTamper(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	codec, err := NewCodec(Config{Key: key, JunkCount: 3, MaxPad: 64})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}

	samples := [][]byte{
		makeFakeWGPacket(1, 148),
		makeFakeWGPacket(2, 92),
		makeFakeWGPacket(3, 64),
		makeFakeWGPacket(4, 32),
		makeFakeWGPacket(4, 1280),
	}
	for _, sample := range samples {
		wrapped, err := codec.Wrap(sample)
		if err != nil {
			t.Fatalf("Wrap(len=%d): %v", len(sample), err)
		}
		if len(wrapped) <= len(sample) {
			t.Fatalf("wrapped len=%d should exceed plain len=%d", len(wrapped), len(sample))
		}
		if IsRawWireGuardPacket(wrapped) {
			t.Fatalf("obfuscated packet unexpectedly looks like raw WG (len=%d)", len(sample))
		}
		unwrapped, ok := codec.Unwrap(wrapped)
		if !ok {
			t.Fatalf("Unwrap failed for len=%d", len(sample))
		}
		if !bytes.Equal(unwrapped, sample) {
			t.Fatalf("round-trip mismatch for len=%d", len(sample))
		}

		// Flip a bit in nonce, ciphertext, and tag -> every tamper must fail Unwrap.
		for _, idx := range []int{0, NonceSize + 1, len(wrapped) - 1} {
			tampered := append([]byte(nil), wrapped...)
			tampered[idx] ^= 0x01
			if _, ok := codec.Unwrap(tampered); ok {
				t.Fatalf("tampered byte at %d unexpectedly passed Unwrap", idx)
			}
		}
	}

	// Wrong key must reject.
	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 0xFF
	otherCodec, _ := NewCodec(Config{Key: otherKey, JunkCount: 3, MaxPad: 64})
	wrapped, _ := codec.Wrap(samples[0])
	if _, ok := otherCodec.Unwrap(wrapped); ok {
		t.Fatal("wrong key unexpectedly passed Unwrap")
	}

	// Junk packets must not pass Unwrap or IsRawWireGuardPacket.
	for i := 0; i < 20; i++ {
		junk, err := codec.MakeJunkPacket()
		if err != nil {
			t.Fatalf("MakeJunkPacket: %v", err)
		}
		if IsRawWireGuardPacket(junk) {
			t.Fatal("junk packet matched IsRawWireGuardPacket")
		}
		if _, ok := codec.Unwrap(junk); ok {
			t.Fatal("junk packet passed Unwrap")
		}
	}
}

func TestCodecDeterministicCrossLanguageVector(t *testing.T) {
	// Deterministic test vector mirrored in Android CoreProtocolTest.kt to guarantee byte-for-byte interop.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	codec, err := NewCodec(Config{Key: key, JunkCount: 3, MaxPad: 64})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}
	plain := makeFakeWGPacket(4, 32)
	nonce := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	pad := []byte{0xAA, 0xBB, 0xCC, 0xDD}

	wrapped, err := codec.WrapWithNonce(plain, nonce, pad)
	if err != nil {
		t.Fatalf("WrapWithNonce: %v", err)
	}
	if len(wrapped) != NonceSize+LengthFieldSize+len(plain)+len(pad)+TagSize {
		t.Fatalf("unexpected wrapped length %d", len(wrapped))
	}
	unwrapped, ok := codec.Unwrap(wrapped)
	if !ok || !bytes.Equal(unwrapped, plain) {
		t.Fatalf("deterministic unwrap failed: ok=%v", ok)
	}
	t.Logf("WGX-OBFS-v1 vector hex (%dB): %s", len(wrapped), hex.EncodeToString(wrapped))
}

func TestDualModeRelaySimultaneousObfsAndLegacyRawAndRebind(t *testing.T) {
	// Mock WireGuard backend on 127.0.0.1:0 that echoes packets back with msgType 2 (92B) for init or flips byte[4] for data.
	wgBackend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock WG backend: %v", err)
	}
	defer wgBackend.Close()

	go func() {
		buf := make([]byte, 65536)
		for {
			n, src, rErr := wgBackend.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			reply := append([]byte(nil), buf[:n]...)
			if len(reply) == 148 && reply[0] == 1 {
				reply = makeFakeWGPacket(2, 92)
			} else {
				reply[4] ^= 0x55
			}
			_, _ = wgBackend.WriteToUDP(reply, src)
		}
	}()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x40 + i)
	}
	codec, err := NewCodec(Config{Key: key, JunkCount: 3, MaxPad: 32})
	if err != nil {
		t.Fatalf("NewCodec: %v", err)
	}

	relay, err := NewDualModeUDPRelay(RelayConfig{
		ListenAddr:     "127.0.0.1:0",
		TargetAddr:     wgBackend.LocalAddr().(*net.UDPAddr),
		Codec:          codec,
		AllowLegacyRaw: true,
		SessionTTL:     2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewDualModeUDPRelay: %v", err)
	}
	defer relay.Close()

	relayEP := relay.ListenAddrPort()

	// 1. Obfuscated v1.3.0 client via ClientObfsProxy.
	obfsProxy, err := NewClientObfsProxy(codec, relayEP)
	if err != nil {
		t.Fatalf("NewClientObfsProxy: %v", err)
	}
	defer obfsProxy.Close()

	obfsClientSock, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(obfsProxy.LocalAddrPort()))
	if err != nil {
		t.Fatalf("dial obfs local proxy: %v", err)
	}
	defer obfsClientSock.Close()

	// Send Handshake Init (148B) -> triggers junk burst + wrapped init -> expects 92B raw WG response back.
	initPkt := makeFakeWGPacket(1, 148)
	if _, err := obfsClientSock.Write(initPkt); err != nil {
		t.Fatalf("obfs client write init: %v", err)
	}
	_ = obfsClientSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBuf := make([]byte, 2048)
	n, err := obfsClientSock.Read(respBuf)
	if err != nil || n != 92 || respBuf[0] != 2 {
		t.Fatalf("obfs client handshake resp failed: n=%d err=%v", n, err)
	}

	// 2. Legacy un-obfuscated v1.0-v1.2 client talking directly to the EXACT same relay port!
	legacySock, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relayEP))
	if err != nil {
		t.Fatalf("dial relay directly as legacy client: %v", err)
	}
	defer legacySock.Close()

	legacyData := makeFakeWGPacket(4, 64)
	if _, err := legacySock.Write(legacyData); err != nil {
		t.Fatalf("legacy client write: %v", err)
	}
	_ = legacySock.SetReadDeadline(time.Now().Add(2 * time.Second))
	n2, err := legacySock.Read(respBuf)
	if err != nil || n2 != len(legacyData) || respBuf[4] != (legacyData[4]^0x55) {
		t.Fatalf("legacy raw client echo failed: n=%d err=%v", n2, err)
	}

	stats := relay.Stats()
	if stats.ObfsSessions != 1 || stats.RawSessions != 1 || stats.ObfsPacketsIn < 1 || stats.RawPacketsIn < 1 {
		t.Fatalf("unexpected dual-mode stats: %+v", stats)
	}
	if stats.DroppedPackets < 3 {
		t.Fatalf("expected junk packets from obfs client to be silently dropped, got dropped=%d", stats.DroppedPackets)
	}

	// 3. Hot port rotation via Rebind!
	probeConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe free port: %v", err)
	}
	newPort := uint16(probeConn.LocalAddr().(*net.UDPAddr).Port)
	_ = probeConn.Close()

	if err := relay.Rebind(newPort); err != nil {
		t.Fatalf("relay.Rebind(%d): %v", newPort, err)
	}
	if relay.ListenPort() != newPort {
		t.Fatalf("ListenPort = %d, want %d", relay.ListenPort(), newPort)
	}

	newEP := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), newPort)
	if err := obfsProxy.UpdateRemote(newEP); err != nil {
		t.Fatalf("obfsProxy.UpdateRemote: %v", err)
	}
	dataPkt := makeFakeWGPacket(4, 128)
	if _, err := obfsClientSock.Write(dataPkt); err != nil {
		t.Fatalf("obfs write after rebind: %v", err)
	}
	_ = obfsClientSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	n3, err := obfsClientSock.Read(respBuf)
	if err != nil || n3 != len(dataPkt) || respBuf[4] != (dataPkt[4]^0x55) {
		t.Fatalf("obfs echo after rebind failed: n=%d err=%v", n3, err)
	}

	// 4. Disabling AllowLegacyRaw blocks legacy clients while keeping obfs working.
	if err := relay.UpdatePolicy(codec, false); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}
	legacyNew, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(newEP))
	if err != nil {
		t.Fatalf("dial legacyNew: %v", err)
	}
	defer legacyNew.Close()
	_, _ = legacyNew.Write(makeFakeWGPacket(4, 64))
	_ = legacyNew.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n4, err := legacyNew.Read(respBuf); err == nil {
		t.Fatalf("expected legacy raw packet to be dropped when AllowLegacyRaw=false, got %d bytes", n4)
	}
}
