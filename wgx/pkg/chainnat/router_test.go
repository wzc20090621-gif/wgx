package chainnat

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildTestIPv4(src, dst [4]byte, proto byte, ttl byte, df bool, l4 []byte) []byte {
	pkt := make([]byte, 20+len(l4))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	if df {
		pkt[6] = 0x40
	}
	pkt[8] = ttl
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4HeaderChecksum(pkt[:20]))
	copy(pkt[20:], l4)
	return pkt
}

func buildTestTCP(src, dst [4]byte, sport, dport uint16, flags byte, opts []byte, payload []byte, df bool) []byte {
	hdrLen := 20 + len(opts)
	for hdrLen%4 != 0 {
		opts = append(opts, 0)
		hdrLen++
	}
	l4 := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4[12] = byte((hdrLen / 4) << 4)
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 65535)
	copy(l4[20:], opts)
	copy(l4[hdrLen:], payload)
	csum := transportChecksum(src, dst, protoTCP, l4, 16)
	binary.BigEndian.PutUint16(l4[16:18], csum)
	return buildTestIPv4(src, dst, protoTCP, 64, df, l4)
}

func buildTestUDP(src, dst [4]byte, sport, dport uint16, payload []byte, zeroCsum bool) []byte {
	l4 := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	copy(l4[8:], payload)
	if !zeroCsum {
		csum := transportChecksum(src, dst, protoUDP, l4, 6)
		binary.BigEndian.PutUint16(l4[6:8], csum)
	}
	return buildTestIPv4(src, dst, protoUDP, 64, false, l4)
}

func buildTestICMPEcho(src, dst [4]byte, icmpType byte, id, seq uint16, payload []byte) []byte {
	l4 := make([]byte, 8+len(payload))
	l4[0] = icmpType
	binary.BigEndian.PutUint16(l4[4:6], id)
	binary.BigEndian.PutUint16(l4[6:8], seq)
	copy(l4[8:], payload)
	binary.BigEndian.PutUint16(l4[2:4], icmpChecksum(l4))
	return buildTestIPv4(src, dst, protoICMP, 64, false, l4)
}

func assertValidIPv4AndL4Checksums(t *testing.T, pkt []byte) {
	t.Helper()
	ihl := int(pkt[0]&0x0f) * 4
	gotIP := binary.BigEndian.Uint16(pkt[10:12])
	wantIP := ipv4HeaderChecksum(pkt[:ihl])
	if gotIP != wantIP {
		t.Fatalf("IPv4 checksum mismatch: got 0x%04x, want 0x%04x", gotIP, wantIP)
	}
	var src, dst [4]byte
	copy(src[:], pkt[12:16])
	copy(dst[:], pkt[16:20])
	switch pkt[9] {
	case protoTCP:
		got := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
		want := transportChecksum(src, dst, protoTCP, pkt[ihl:], 16)
		if got != want {
			t.Fatalf("TCP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	case protoUDP:
		got := binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8])
		if got != 0 {
			want := transportChecksum(src, dst, protoUDP, pkt[ihl:], 6)
			if got != want {
				t.Fatalf("UDP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
			}
		}
	case protoICMP:
		got := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		want := icmpChecksum(pkt[ihl:])
		if got != want {
			t.Fatalf("ICMP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	}
}

func newTestRouter(t *testing.T, nowFn func() time.Time) *Router {
	t.Helper()
	r, err := NewRouter(Config{
		DownstreamSubnet:    netip.MustParsePrefix("10.254.0.0/24"),
		DownstreamGatewayIP: netip.MustParseAddr("10.254.0.1"),
		UpstreamIP:          netip.MustParseAddr("10.255.0.2"),
		UpstreamMTU:         1380,
		AllowPeerToPeer:     true,
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return r
}

func TestTCPSNATDNATAndMSSClampingEvenAndOddAligned(t *testing.T) {
	r := newTestRouter(t, nil)
	c1 := [4]byte{10, 254, 0, 2}
	c2 := [4]byte{10, 254, 0, 3}
	srv := [4]byte{1, 1, 1, 1}
	upIP := [4]byte{10, 255, 0, 2}

	// Client 1 SYN with even-aligned MSS=1460
	synOptsEven := []byte{2, 4, 0x05, 0xb4} // MSS 1460
	pkt1 := buildTestTCP(c1, srv, 50000, 443, 0x02, synOptsEven, nil, true)
	out1, dir1 := r.ProcessFromDownstream(pkt1)
	if dir1 != ToUpstream {
		t.Fatalf("dir1 = %v, want ToUpstream", dir1)
	}
	assertValidIPv4AndL4Checksums(t, out1)
	if !bytes.Equal(out1[12:16], upIP[:]) {
		t.Fatalf("srcIP not rewritten to upstreamIP: %v", out1[12:16])
	}
	gotMSS1 := binary.BigEndian.Uint16(out1[42:44])
	if gotMSS1 != 1340 {
		t.Fatalf("clamped MSS (even) = %d, want 1340", gotMSS1)
	}
	mapped1 := binary.BigEndian.Uint16(out1[20:22])

	// Client 2 SYN using SAME source port 50000 with ODD-aligned MSS=1460 (preceded by NOP)
	synOptsOdd := []byte{1, 2, 4, 0x05, 0xb4, 1, 1, 0}
	pkt2 := buildTestTCP(c2, srv, 50000, 443, 0x02, synOptsOdd, nil, true)
	out2, dir2 := r.ProcessFromDownstream(pkt2)
	if dir2 != ToUpstream {
		t.Fatalf("dir2 = %v, want ToUpstream", dir2)
	}
	assertValidIPv4AndL4Checksums(t, out2)
	gotMSS2 := binary.BigEndian.Uint16(out2[43:45])
	if gotMSS2 != 1340 {
		t.Fatalf("clamped MSS (odd) = %d, want 1340", gotMSS2)
	}
	mapped2 := binary.BigEndian.Uint16(out2[20:22])
	if mapped1 == mapped2 {
		t.Fatalf("expected distinct mapped ports for two clients, both got %d", mapped1)
	}

	// Server SYN-ACK returning to mapped2 with MSS=1460
	synAck := buildTestTCP(srv, upIP, 443, mapped2, 0x12, synOptsEven, nil, true)
	back2, dirBack := r.ProcessFromUpstream(synAck)
	if dirBack != ToDownstream {
		t.Fatalf("dirBack = %v, want ToDownstream", dirBack)
	}
	assertValidIPv4AndL4Checksums(t, back2)
	if !bytes.Equal(back2[16:20], c2[:]) {
		t.Fatalf("dstIP = %v, want %v", back2[16:20], c2)
	}
	if dport := binary.BigEndian.Uint16(back2[22:24]); dport != 50000 {
		t.Fatalf("dstPort = %d, want 50000", dport)
	}
	if mss := binary.BigEndian.Uint16(back2[42:44]); mss != 1340 {
		t.Fatalf("SYN-ACK clamped MSS = %d, want 1340", mss)
	}
}

func TestUDPSNATDNATAndZeroChecksum(t *testing.T) {
	r := newTestRouter(t, nil)
	client := [4]byte{10, 254, 0, 5}
	dns := [4]byte{8, 8, 8, 8}
	upIP := [4]byte{10, 255, 0, 2}

	// Non-zero UDP checksum
	req := buildTestUDP(client, dns, 41234, 53, []byte("hello-dns"), false)
	out, dir := r.ProcessFromDownstream(req)
	if dir != ToUpstream {
		t.Fatalf("dir = %v, want ToUpstream", dir)
	}
	assertValidIPv4AndL4Checksums(t, out)
	mappedPort := binary.BigEndian.Uint16(out[20:22])

	resp := buildTestUDP(dns, upIP, 53, mappedPort, []byte("reply-dns-123"), false)
	back, dir2 := r.ProcessFromUpstream(resp)
	if dir2 != ToDownstream {
		t.Fatalf("dir2 = %v, want ToDownstream", dir2)
	}
	assertValidIPv4AndL4Checksums(t, back)
	if !bytes.Equal(back[16:20], client[:]) || binary.BigEndian.Uint16(back[22:24]) != 41234 {
		t.Fatalf("reverse UDP DNAT mismatch")
	}

	// Zero UDP checksum must stay zero per RFC 768
	reqZero := buildTestUDP(client, dns, 41235, 53, []byte("zero"), true)
	outZero, dirZero := r.ProcessFromDownstream(reqZero)
	if dirZero != ToUpstream {
		t.Fatalf("dirZero = %v, want ToUpstream", dirZero)
	}
	if binary.BigEndian.Uint16(outZero[26:28]) != 0 {
		t.Fatalf("expected zero UDP checksum to remain 0, got 0x%04x", binary.BigEndian.Uint16(outZero[26:28]))
	}
}

func TestICMPEchoGatewayAndEmbeddedErrorTranslation(t *testing.T) {
	r := newTestRouter(t, nil)
	client := [4]byte{10, 254, 0, 2}
	gw := [4]byte{10, 254, 0, 1}
	ext := [4]byte{9, 9, 9, 9}
	upIP := [4]byte{10, 255, 0, 2}

	// 1. Ping Hop 1 gateway IP -> synthesized Echo Reply
	pingGW := buildTestICMPEcho(client, gw, icmpTypeEchoRequest, 0x1234, 7, []byte("ping-gw"))
	gwReply, dirGW := r.ProcessFromDownstream(pingGW)
	if dirGW != ToDownstream {
		t.Fatalf("dirGW = %v, want ToDownstream", dirGW)
	}
	assertValidIPv4AndL4Checksums(t, gwReply)
	if !bytes.Equal(gwReply[12:16], gw[:]) || !bytes.Equal(gwReply[16:20], client[:]) || gwReply[20] != icmpTypeEchoReply {
		t.Fatalf("unexpected gateway echo reply")
	}

	// 2. Ping external IP -> SNAT -> DNAT reply
	pingExt := buildTestICMPEcho(client, ext, icmpTypeEchoRequest, 0x55aa, 1, []byte("ping-ext"))
	outPing, dirOut := r.ProcessFromDownstream(pingExt)
	if dirOut != ToUpstream {
		t.Fatalf("dirOut = %v, want ToUpstream", dirOut)
	}
	assertValidIPv4AndL4Checksums(t, outPing)
	mappedID := binary.BigEndian.Uint16(outPing[24:26])

	echoRep := buildTestICMPEcho(ext, upIP, icmpTypeEchoReply, mappedID, 1, []byte("ping-ext"))
	backPing, dirBack := r.ProcessFromUpstream(echoRep)
	if dirBack != ToDownstream {
		t.Fatalf("dirBack = %v, want ToDownstream", dirBack)
	}
	assertValidIPv4AndL4Checksums(t, backPing)
	if binary.BigEndian.Uint16(backPing[24:26]) != 0x55aa {
		t.Fatalf("restored ICMP ID = 0x%04x, want 0x55aa", binary.BigEndian.Uint16(backPing[24:26]))
	}

	// 3. Embedded ICMP Time Exceeded referencing a NAT'd UDP packet (traceroute / PMTUD)
	udpOut, _ := r.ProcessFromDownstream(buildTestUDP(client, ext, 53333, 33434, []byte("trace"), false))
	quote := append([]byte(nil), udpOut[:28]...)
	icmpErrL4 := make([]byte, 8+len(quote))
	icmpErrL4[0] = icmpTypeTimeExceeded
	copy(icmpErrL4[8:], quote)
	binary.BigEndian.PutUint16(icmpErrL4[2:4], icmpChecksum(icmpErrL4))
	icmpErrPkt := buildTestIPv4([4]byte{203, 0, 113, 1}, upIP, protoICMP, 64, false, icmpErrL4)

	translated, dirErr := r.ProcessFromUpstream(icmpErrPkt)
	if dirErr != ToDownstream {
		t.Fatalf("dirErr = %v, want ToDownstream", dirErr)
	}
	assertValidIPv4AndL4Checksums(t, translated)
	if !bytes.Equal(translated[16:20], client[:]) {
		t.Fatalf("outer dstIP = %v, want %v", translated[16:20], client)
	}
	// Verify embedded inner IP src & UDP sport were restored to client:53333
	inner := translated[28:]
	if !bytes.Equal(inner[12:16], client[:]) {
		t.Fatalf("inner srcIP = %v, want %v", inner[12:16], client)
	}
	if gotInnerCsum := binary.BigEndian.Uint16(inner[10:12]); gotInnerCsum != ipv4HeaderChecksum(inner[:20]) {
		t.Fatalf("inner IPv4 checksum invalid")
	}
	if gotSport := binary.BigEndian.Uint16(inner[20:22]); gotSport != 53333 {
		t.Fatalf("inner UDP sport = %d, want 53333", gotSport)
	}
}

func TestOversizedDFPacketSendsICMPFragNeeded(t *testing.T) {
	r := newTestRouter(t, nil)
	client := [4]byte{10, 254, 0, 2}
	ext := [4]byte{1, 1, 1, 1}

	bigPayload := make([]byte, 1370) // total 20 + 20 + 1370 = 1410 > 1380
	bigTCP := buildTestTCP(client, ext, 51000, 443, 0x10, nil, bigPayload, true)
	reply, dir := r.ProcessFromDownstream(bigTCP)
	if dir != ToDownstream {
		t.Fatalf("dir = %v, want ToDownstream", dir)
	}
	assertValidIPv4AndL4Checksums(t, reply)
	if reply[20] != icmpTypeDestUnreachable || reply[21] != icmpCodeFragNeeded {
		t.Fatalf("ICMP type/code = %d/%d, want 3/4", reply[20], reply[21])
	}
	if mtu := binary.BigEndian.Uint16(reply[26:28]); mtu != 1380 {
		t.Fatalf("advertised next-hop MTU = %d, want 1380", mtu)
	}
}

func TestHairpinAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	r := newTestRouter(t, func() time.Time { return now })

	c1 := [4]byte{10, 254, 0, 2}
	c2 := [4]byte{10, 254, 0, 3}
	ext := [4]byte{8, 8, 8, 8}

	// Hairpin enabled -> routes directly back to downstream
	p2p := buildTestUDP(c1, c2, 10000, 20000, []byte("lan"), false)
	out, dir := r.ProcessFromDownstream(p2p)
	if dir != ToDownstream {
		t.Fatalf("hairpin dir = %v, want ToDownstream", dir)
	}
	assertValidIPv4AndL4Checksums(t, out)
	if out[8] != 63 {
		t.Fatalf("TTL = %d, want 63", out[8])
	}

	// Disable hairpin -> dropped
	_ = r.UpdateConfig(1380, false)
	if _, dir2 := r.ProcessFromDownstream(buildTestUDP(c1, c2, 10000, 20000, []byte("lan"), false)); dir2 != Drop {
		t.Fatalf("expected Drop when peer-to-peer disabled, got %v", dir2)
	}

	// Allocate UDP NAT entry and advance clock past udpIdleTimeout
	_, dir3 := r.ProcessFromDownstream(buildTestUDP(c1, ext, 11111, 53, []byte("q"), false))
	if dir3 != ToUpstream {
		t.Fatalf("dir3 = %v, want ToUpstream", dir3)
	}
	if st := r.Stats(); st.ActiveUDP != 1 {
		t.Fatalf("ActiveUDP = %d, want 1", st.ActiveUDP)
	}
	now = now.Add(udpIdleTimeout + time.Second)
	if evicted := r.ReapExpired(); evicted != 1 {
		t.Fatalf("ReapExpired = %d, want 1", evicted)
	}
	if st := r.Stats(); st.ActiveUDP != 0 {
		t.Fatalf("ActiveUDP after reap = %d, want 0", st.ActiveUDP)
	}
}
