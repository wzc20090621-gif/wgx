package chainnat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	protoICMP byte = 1
	protoTCP  byte = 6
	protoUDP  byte = 17

	icmpTypeEchoReply       byte = 0
	icmpTypeDestUnreachable byte = 3
	icmpCodeFragNeeded      byte = 4
	icmpTypeEchoRequest     byte = 8
	icmpTypeTimeExceeded    byte = 11
	icmpTypeParamProblem    byte = 12

	defaultPortRangeStart uint16 = 20000
	defaultPortRangeEnd   uint16 = 60000
	defaultUpstreamMTU           = 1380

	tcpIdleTimeout    = 15 * time.Minute
	tcpClosingTimeout = 30 * time.Second
	tcpResetTimeout   = 10 * time.Second
	udpIdleTimeout    = 2 * time.Minute
	icmpIdleTimeout   = 60 * time.Second
)

// Direction indicates where a processed packet should be emitted.
type Direction int

const (
	Drop Direction = iota
	ToUpstream
	ToDownstream
)

// Config configures an in-process L3 IPv4 stateful NAT router between a downstream
// WireGuard device (serving clients) and an upstream WireGuard device (connecting to Hop 2).
type Config struct {
	DownstreamSubnet    netip.Prefix
	DownstreamGatewayIP netip.Addr
	UpstreamIP          netip.Addr
	UpstreamMTU         int
	AllowPeerToPeer     bool
	PortRangeStart      uint16
	PortRangeEnd        uint16
	Now                 func() time.Time
}

// Stats holds live forwarding and NAT session telemetry counters.
type Stats struct {
	UpPackets      uint64 `json:"upPackets"`
	DownPackets    uint64 `json:"downPackets"`
	UpBytes        uint64 `json:"upBytes"`
	DownBytes      uint64 `json:"downBytes"`
	HairpinPackets uint64 `json:"hairpinPackets"`
	DroppedPackets uint64 `json:"droppedPackets"`
	MSSClamped     uint64 `json:"mssClamped"`
	FragNeededSent uint64 `json:"fragNeededSent"`
	ActiveTCP      int    `json:"activeTcp"`
	ActiveUDP      int    `json:"activeUdp"`
	ActiveICMP     int    `json:"activeIcmp"`
}

type natKey struct {
	proto    byte
	clientIP [4]byte
	origID   uint16 // source port for TCP/UDP, echo ID for ICMP
}

type natRevKey struct {
	proto    byte
	mappedID uint16
}

type natEntry struct {
	key        natKey
	mappedID   uint16
	lastSeen   time.Time
	timeout    time.Duration
}

// Router performs zero-OS-route stateful IPv4 SNAT/DNAT, gateway ICMP echo handling,
// optional peer-to-peer hairpin routing, TCP MSS clamping, and PMTUD ICMP translation.
type Router struct {
	mu           sync.RWMutex
	downSubnet   netip.Prefix
	downGW       [4]byte
	upstreamIP   [4]byte
	upstreamMTU  int
	allowP2P     bool
	portStart    uint16
	portEnd      uint16
	now          func() time.Time

	natMu    sync.Mutex
	fwd      map[natKey]*natEntry
	rev      map[natRevKey]*natEntry
	nextPort map[byte]uint16

	upPackets      atomic.Uint64
	downPackets    atomic.Uint64
	upBytes        atomic.Uint64
	downBytes      atomic.Uint64
	hairpinPackets atomic.Uint64
	droppedPackets atomic.Uint64
	mssClamped     atomic.Uint64
	fragNeededSent atomic.Uint64
}

// NewRouter constructs a validated Router.
func NewRouter(cfg Config) (*Router, error) {
	if !cfg.DownstreamSubnet.IsValid() || !cfg.DownstreamSubnet.Addr().Is4() {
		return nil, errors.New("chainnat: valid IPv4 DownstreamSubnet is required")
	}
	if !cfg.DownstreamGatewayIP.IsValid() || !cfg.DownstreamGatewayIP.Unmap().Is4() {
		return nil, errors.New("chainnat: valid IPv4 DownstreamGatewayIP is required")
	}
	if !cfg.UpstreamIP.IsValid() || !cfg.UpstreamIP.Unmap().Is4() {
		return nil, errors.New("chainnat: valid IPv4 UpstreamIP is required")
	}

	mtu := cfg.UpstreamMTU
	if mtu <= 0 {
		mtu = defaultUpstreamMTU
	}
	if mtu < 576 || mtu > 65535 {
		return nil, fmt.Errorf("chainnat: invalid UpstreamMTU %d (want 576..65535)", mtu)
	}

	pStart := cfg.PortRangeStart
	pEnd := cfg.PortRangeEnd
	if pStart == 0 {
		pStart = defaultPortRangeStart
	}
	if pEnd == 0 {
		pEnd = defaultPortRangeEnd
	}
	if pStart < 1024 || pEnd < pStart {
		return nil, fmt.Errorf("chainnat: invalid port range %d..%d", pStart, pEnd)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Router{
		downSubnet:  cfg.DownstreamSubnet.Masked(),
		downGW:      cfg.DownstreamGatewayIP.Unmap().As4(),
		upstreamIP:  cfg.UpstreamIP.Unmap().As4(),
		upstreamMTU: mtu,
		allowP2P:    cfg.AllowPeerToPeer,
		portStart:   pStart,
		portEnd:     pEnd,
		now:         nowFn,
		fwd:         make(map[natKey]*natEntry),
		rev:         make(map[natRevKey]*natEntry),
		nextPort: map[byte]uint16{
			protoTCP:  pStart,
			protoUDP:  pStart,
			protoICMP: pStart,
		},
	}, nil
}

// UpdateConfig hot-updates mutable parameters (upstream MTU and peer-to-peer policy).
func (r *Router) UpdateConfig(upstreamMTU int, allowPeerToPeer bool) error {
	if upstreamMTU <= 0 {
		upstreamMTU = defaultUpstreamMTU
	}
	if upstreamMTU < 576 || upstreamMTU > 65535 {
		return fmt.Errorf("chainnat: invalid UpstreamMTU %d (want 576..65535)", upstreamMTU)
	}
	r.mu.Lock()
	r.upstreamMTU = upstreamMTU
	r.allowP2P = allowPeerToPeer
	r.mu.Unlock()
	return nil
}

// EffectiveMTU returns the currently active upstream MTU used for MSS clamping and PMTUD.
func (r *Router) EffectiveMTU() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upstreamMTU
}

// Stats returns a snapshot of forwarding counters and active NAT table sizes.
func (r *Router) Stats() Stats {
	var tcpCnt, udpCnt, icmpCnt int
	r.natMu.Lock()
	for k := range r.fwd {
		switch k.proto {
		case protoTCP:
			tcpCnt++
		case protoUDP:
			udpCnt++
		case protoICMP:
			icmpCnt++
		}
	}
	r.natMu.Unlock()

	return Stats{
		UpPackets:      r.upPackets.Load(),
		DownPackets:    r.downPackets.Load(),
		UpBytes:        r.upBytes.Load(),
		DownBytes:      r.downBytes.Load(),
		HairpinPackets: r.hairpinPackets.Load(),
		DroppedPackets: r.droppedPackets.Load(),
		MSSClamped:     r.mssClamped.Load(),
		FragNeededSent: r.fragNeededSent.Load(),
		ActiveTCP:      tcpCnt,
		ActiveUDP:      udpCnt,
		ActiveICMP:     icmpCnt,
	}
}

// ReapExpired removes idle NAT mappings past their protocol timeout and returns the count evicted.
func (r *Router) ReapExpired() int {
	now := r.now()
	evicted := 0
	r.natMu.Lock()
	for k, e := range r.fwd {
		if now.Sub(e.lastSeen) > e.timeout {
			delete(r.fwd, k)
			delete(r.rev, natRevKey{proto: k.proto, mappedID: e.mappedID})
			evicted++
		}
	}
	r.natMu.Unlock()
	return evicted
}

// ProcessFromDownstream handles one raw IP packet decrypted from a downstream client peer.
// It may mutate pkt in place and return it, or return a newly synthesized reply packet.
func (r *Router) ProcessFromDownstream(pkt []byte) ([]byte, Direction) {
	pkt, ihl, ok := validateIPv4(pkt)
	if !ok {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	var srcIP, dstIP [4]byte
	copy(srcIP[:], pkt[12:16])
	copy(dstIP[:], pkt[16:20])
	proto := pkt[9]

	r.mu.RLock()
	downSubnet := r.downSubnet
	downGW := r.downGW
	upIP := r.upstreamIP
	upMTU := r.upstreamMTU
	allowP2P := r.allowP2P
	r.mu.RUnlock()

	// 1. Traffic addressed to Hop 1's virtual gateway IP (e.g. ping 10.254.0.1).
	if dstIP == downGW {
		if proto == protoICMP && len(pkt) >= ihl+8 && pkt[ihl] == icmpTypeEchoRequest {
			reply := buildICMPEchoReply(pkt, ihl)
			r.downPackets.Add(1)
			r.downBytes.Add(uint64(len(reply)))
			return reply, ToDownstream
		}
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	// 2. Peer-to-peer traffic within Hop 1's own downstream subnet.
	dstAddr := netip.AddrFrom4(dstIP)
	if downSubnet.Contains(dstAddr) {
		if !allowP2P {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		if !decrementTTL(pkt) {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		r.hairpinPackets.Add(1)
		return pkt, ToDownstream
	}

	// 3. PMTUD check: if packet exceeds upstream MTU and DF is set, emit ICMP Frag Needed.
	if len(pkt) > upMTU && (pkt[6]&0x40) != 0 {
		if proto != protoICMP || (len(pkt) >= ihl+1 && !isICMPError(pkt[ihl])) {
			icmpErr := buildICMPFragNeeded(downGW, pkt, ihl, uint16(upMTU))
			r.fragNeededSent.Add(1)
			r.downPackets.Add(1)
			r.downBytes.Add(uint64(len(icmpErr)))
			return icmpErr, ToDownstream
		}
	}

	// Ignore fragmented non-first IPv4 fragments (no L4 header to translate).
	fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOff != 0 {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	if !decrementTTL(pkt) {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	switch proto {
	case protoTCP:
		if len(pkt) < ihl+20 {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		tcpFlags := pkt[ihl+13]
		timeout := tcpTimeoutForFlags(tcpFlags)

		mappedPort, ok := r.allocOrRefresh(natKey{proto: protoTCP, clientIP: srcIP, origID: srcPort}, timeout)
		if !ok {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

		// Clamp TCP MSS on SYN/SYN-ACK packets so connections never stall on reduced MTU links.
		if (tcpFlags & 0x02) != 0 {
			if clampTCPMSS(pkt, ihl, upMTU) {
				r.mssClamped.Add(1)
			}
		}

		// Rewrite IPv4 srcIP -> upIP and TCP srcPort -> mappedPort with RFC 1624 checksum updates.
		ipCsum := binary.BigEndian.Uint16(pkt[10:12])
		ipCsum = updateChecksum32(ipCsum, srcIP, upIP)
		copy(pkt[12:16], upIP[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

		tcpCsum := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
		tcpCsum = updateChecksum32(tcpCsum, srcIP, upIP)
		tcpCsum = updateChecksum16(tcpCsum, srcPort, mappedPort)
		binary.BigEndian.PutUint16(pkt[ihl:ihl+2], mappedPort)
		binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], tcpCsum)

	case protoUDP:
		if len(pkt) < ihl+8 {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
		mappedPort, ok := r.allocOrRefresh(natKey{proto: protoUDP, clientIP: srcIP, origID: srcPort}, udpIdleTimeout)
		if !ok {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

		ipCsum := binary.BigEndian.Uint16(pkt[10:12])
		ipCsum = updateChecksum32(ipCsum, srcIP, upIP)
		copy(pkt[12:16], upIP[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

		udpCsum := binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8])
		udpCsum = updateUDPChecksum32(udpCsum, srcIP, upIP)
		udpCsum = updateUDPChecksum16(udpCsum, srcPort, mappedPort)
		binary.BigEndian.PutUint16(pkt[ihl:ihl+2], mappedPort)
		binary.BigEndian.PutUint16(pkt[ihl+6:ihl+8], udpCsum)

	case protoICMP:
		if len(pkt) < ihl+8 || pkt[ihl] != icmpTypeEchoRequest {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		origID := binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])
		mappedID, ok := r.allocOrRefresh(natKey{proto: protoICMP, clientIP: srcIP, origID: origID}, icmpIdleTimeout)
		if !ok {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

		ipCsum := binary.BigEndian.Uint16(pkt[10:12])
		ipCsum = updateChecksum32(ipCsum, srcIP, upIP)
		copy(pkt[12:16], upIP[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

		icCsum := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		icCsum = updateChecksum16(icCsum, origID, mappedID)
		binary.BigEndian.PutUint16(pkt[ihl+4:ihl+6], mappedID)
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], icCsum)

	default:
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	r.upPackets.Add(1)
	r.upBytes.Add(uint64(len(pkt)))
	return pkt, ToUpstream
}

// ProcessFromUpstream handles one raw IP packet decrypted from the upstream Hop 2 tunnel.
func (r *Router) ProcessFromUpstream(pkt []byte) ([]byte, Direction) {
	pkt, ihl, ok := validateIPv4(pkt)
	if !ok {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	r.mu.RLock()
	upIP := r.upstreamIP
	upMTU := r.upstreamMTU
	r.mu.RUnlock()

	var dstIP [4]byte
	copy(dstIP[:], pkt[16:20])
	if dstIP != upIP {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOff != 0 {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	if !decrementTTL(pkt) {
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	proto := pkt[9]
	switch proto {
	case protoTCP:
		if len(pkt) < ihl+20 {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		mappedPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		tcpFlags := pkt[ihl+13]
		entry, found := r.lookupReverse(protoTCP, mappedPort, tcpTimeoutForFlags(tcpFlags))
		if !found {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

		if (tcpFlags & 0x02) != 0 {
			if clampTCPMSS(pkt, ihl, upMTU) {
				r.mssClamped.Add(1)
			}
		}

		ipCsum := binary.BigEndian.Uint16(pkt[10:12])
		ipCsum = updateChecksum32(ipCsum, upIP, entry.key.clientIP)
		copy(pkt[16:20], entry.key.clientIP[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

		tcpCsum := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
		tcpCsum = updateChecksum32(tcpCsum, upIP, entry.key.clientIP)
		tcpCsum = updateChecksum16(tcpCsum, mappedPort, entry.key.origID)
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], entry.key.origID)
		binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], tcpCsum)

	case protoUDP:
		if len(pkt) < ihl+8 {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		mappedPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		entry, found := r.lookupReverse(protoUDP, mappedPort, udpIdleTimeout)
		if !found {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

		ipCsum := binary.BigEndian.Uint16(pkt[10:12])
		ipCsum = updateChecksum32(ipCsum, upIP, entry.key.clientIP)
		copy(pkt[16:20], entry.key.clientIP[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

		udpCsum := binary.BigEndian.Uint16(pkt[ihl+6 : ihl+8])
		udpCsum = updateUDPChecksum32(udpCsum, upIP, entry.key.clientIP)
		udpCsum = updateUDPChecksum16(udpCsum, mappedPort, entry.key.origID)
		binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], entry.key.origID)
		binary.BigEndian.PutUint16(pkt[ihl+6:ihl+8], udpCsum)

	case protoICMP:
		if len(pkt) < ihl+8 {
			r.droppedPackets.Add(1)
			return nil, Drop
		}
		icmpType := pkt[ihl]
		if icmpType == icmpTypeEchoReply {
			mappedID := binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])
			entry, found := r.lookupReverse(protoICMP, mappedID, icmpIdleTimeout)
			if !found {
				r.droppedPackets.Add(1)
				return nil, Drop
			}

			ipCsum := binary.BigEndian.Uint16(pkt[10:12])
			ipCsum = updateChecksum32(ipCsum, upIP, entry.key.clientIP)
			copy(pkt[16:20], entry.key.clientIP[:])
			binary.BigEndian.PutUint16(pkt[10:12], ipCsum)

			icCsum := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
			icCsum = updateChecksum16(icCsum, mappedID, entry.key.origID)
			binary.BigEndian.PutUint16(pkt[ihl+4:ihl+6], entry.key.origID)
			binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], icCsum)
		} else if isICMPError(icmpType) {
			if !r.translateInboundICMPError(pkt, ihl, upIP) {
				r.droppedPackets.Add(1)
				return nil, Drop
			}
		} else {
			r.droppedPackets.Add(1)
			return nil, Drop
		}

	default:
		r.droppedPackets.Add(1)
		return nil, Drop
	}

	r.downPackets.Add(1)
	r.downBytes.Add(uint64(len(pkt)))
	return pkt, ToDownstream
}

func (r *Router) translateInboundICMPError(pkt []byte, outerIHL int, upIP [4]byte) bool {
	innerOff := outerIHL + 8
	if len(pkt) < innerOff+20 {
		return false
	}
	if pkt[innerOff]>>4 != 4 {
		return false
	}
	innerIHL := int(pkt[innerOff]&0x0f) * 4
	if innerIHL < 20 || len(pkt) < innerOff+innerIHL+8 {
		return false
	}
	var innerSrc [4]byte
	copy(innerSrc[:], pkt[innerOff+12:innerOff+16])
	if innerSrc != upIP {
		return false
	}

	innerProto := pkt[innerOff+9]
	innerL4 := innerOff + innerIHL

	var (
		clientIP [4]byte
		origID   uint16
		mappedID uint16
	)
	switch innerProto {
	case protoTCP, protoUDP:
		mappedID = binary.BigEndian.Uint16(pkt[innerL4 : innerL4+2])
		entry, found := r.lookupReverse(innerProto, mappedID, 0)
		if !found {
			return false
		}
		clientIP = entry.key.clientIP
		origID = entry.key.origID
		binary.BigEndian.PutUint16(pkt[innerL4:innerL4+2], origID)
	case protoICMP:
		if pkt[innerL4] != icmpTypeEchoRequest {
			return false
		}
		mappedID = binary.BigEndian.Uint16(pkt[innerL4+4 : innerL4+6])
		entry, found := r.lookupReverse(protoICMP, mappedID, 0)
		if !found {
			return false
		}
		clientIP = entry.key.clientIP
		origID = entry.key.origID
		innerIC := binary.BigEndian.Uint16(pkt[innerL4+2 : innerL4+4])
		innerIC = updateChecksum16(innerIC, mappedID, origID)
		binary.BigEndian.PutUint16(pkt[innerL4+4:innerL4+6], origID)
		binary.BigEndian.PutUint16(pkt[innerL4+2:innerL4+4], innerIC)
	default:
		return false
	}

	// Update embedded inner IPv4 source IP & header checksum.
	innerIPCsum := binary.BigEndian.Uint16(pkt[innerOff+10 : innerOff+12])
	innerIPCsum = updateChecksum32(innerIPCsum, upIP, clientIP)
	copy(pkt[innerOff+12:innerOff+16], clientIP[:])
	binary.BigEndian.PutUint16(pkt[innerOff+10:innerOff+12], innerIPCsum)

	// Update outer IPv4 destination IP & header checksum.
	outerIPCsum := binary.BigEndian.Uint16(pkt[10:12])
	outerIPCsum = updateChecksum32(outerIPCsum, upIP, clientIP)
	copy(pkt[16:20], clientIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], outerIPCsum)

	// Recompute outer ICMP checksum over the entire ICMP message.
	binary.BigEndian.PutUint16(pkt[outerIHL+2:outerIHL+4], icmpChecksum(pkt[outerIHL:]))
	return true
}

func (r *Router) allocOrRefresh(key natKey, timeout time.Duration) (uint16, bool) {
	now := r.now()
	r.natMu.Lock()
	defer r.natMu.Unlock()

	if existing, ok := r.fwd[key]; ok {
		existing.lastSeen = now
		if timeout > 0 {
			existing.timeout = timeout
		}
		return existing.mappedID, true
	}

	span := int(r.portEnd) - int(r.portStart) + 1
	cursor := r.nextPort[key.proto]
	if cursor < r.portStart || cursor > r.portEnd {
		cursor = r.portStart
	}

	for attempt := 0; attempt < span; attempt++ {
		cand := cursor
		if cursor == r.portEnd {
			cursor = r.portStart
		} else {
			cursor++
		}
		rk := natRevKey{proto: key.proto, mappedID: cand}
		if cur, occupied := r.rev[rk]; occupied {
			if now.Sub(cur.lastSeen) <= cur.timeout {
				continue
			}
			// Reclaim expired entry immediately.
			delete(r.fwd, cur.key)
			delete(r.rev, rk)
		}

		entry := &natEntry{
			key:      key,
			mappedID: cand,
			lastSeen: now,
			timeout:  timeout,
		}
		r.fwd[key] = entry
		r.rev[rk] = entry
		r.nextPort[key.proto] = cursor
		return cand, true
	}
	return 0, false
}

func (r *Router) lookupReverse(proto byte, mappedID uint16, refreshTimeout time.Duration) (natEntry, bool) {
	now := r.now()
	r.natMu.Lock()
	defer r.natMu.Unlock()

	rk := natRevKey{proto: proto, mappedID: mappedID}
	entry, ok := r.rev[rk]
	if !ok {
		return natEntry{}, false
	}
	if now.Sub(entry.lastSeen) > entry.timeout {
		delete(r.fwd, entry.key)
		delete(r.rev, rk)
		return natEntry{}, false
	}
	entry.lastSeen = now
	if refreshTimeout > 0 {
		entry.timeout = refreshTimeout
	}
	return *entry, true
}

func validateIPv4(pkt []byte) ([]byte, int, bool) {
	if len(pkt) < 20 {
		return nil, 0, false
	}
	if pkt[0]>>4 != 4 {
		return nil, 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return nil, 0, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return nil, 0, false
	}
	return pkt[:totalLen], ihl, true
}

func decrementTTL(pkt []byte) bool {
	ttl := pkt[8]
	if ttl <= 1 {
		return false
	}
	oldWord := binary.BigEndian.Uint16(pkt[8:10])
	pkt[8] = ttl - 1
	newWord := binary.BigEndian.Uint16(pkt[8:10])
	csum := binary.BigEndian.Uint16(pkt[10:12])
	binary.BigEndian.PutUint16(pkt[10:12], updateChecksum16(csum, oldWord, newWord))
	return true
}

func tcpTimeoutForFlags(flags byte) time.Duration {
	if (flags & 0x04) != 0 { // RST
		return tcpResetTimeout
	}
	if (flags & 0x01) != 0 { // FIN
		return tcpClosingTimeout
	}
	return tcpIdleTimeout
}

func isICMPError(icmpType byte) bool {
	return icmpType == icmpTypeDestUnreachable || icmpType == icmpTypeTimeExceeded || icmpType == icmpTypeParamProblem
}

func clampTCPMSS(pkt []byte, ihl int, effectiveMTU int) bool {
	if effectiveMTU <= 40 || len(pkt) < ihl+20 {
		return false
	}
	tcpHdrLen := int(pkt[ihl+12]>>4) * 4
	if tcpHdrLen <= 20 || ihl+tcpHdrLen > len(pkt) {
		return false
	}
	maxMSS := uint16(effectiveMTU - 40)
	end := ihl + tcpHdrLen
	pos := ihl + 20
	for pos < end {
		kind := pkt[pos]
		switch kind {
		case 0: // End of options
			return false
		case 1: // NOP
			pos++
		case 2: // MSS
			if pos+4 > end || pkt[pos+1] != 4 {
				return false
			}
			origMSS := binary.BigEndian.Uint16(pkt[pos+2 : pos+4])
			if origMSS > maxMSS {
				binary.BigEndian.PutUint16(pkt[pos+2:pos+4], maxMSS)
				tcpCsum := binary.BigEndian.Uint16(pkt[ihl+16 : ihl+18])
				tcpCsum = updateChecksum16AtOffset(tcpCsum, origMSS, maxMSS, (pos+2)-ihl)
				binary.BigEndian.PutUint16(pkt[ihl+16:ihl+18], tcpCsum)
				return true
			}
			return false
		default:
			if pos+2 > end {
				return false
			}
			optLen := int(pkt[pos+1])
			if optLen < 2 || pos+optLen > end {
				return false
			}
			pos += optLen
		}
	}
	return false
}

func buildICMPEchoReply(req []byte, reqIHL int) []byte {
	icmpLen := len(req) - reqIHL
	reply := make([]byte, 20+icmpLen)
	reply[0] = 0x45
	reply[1] = req[1]
	binary.BigEndian.PutUint16(reply[2:4], uint16(len(reply)))
	binary.BigEndian.PutUint16(reply[4:6], binary.BigEndian.Uint16(req[4:6]))
	reply[8] = 64
	reply[9] = protoICMP
	copy(reply[12:16], req[16:20]) // src = gateway IP
	copy(reply[16:20], req[12:16]) // dst = client IP
	binary.BigEndian.PutUint16(reply[10:12], ipv4HeaderChecksum(reply[:20]))

	copy(reply[20:], req[reqIHL:])
	reply[20] = icmpTypeEchoReply
	reply[21] = 0
	binary.BigEndian.PutUint16(reply[22:24], icmpChecksum(reply[20:]))
	return reply
}

func buildICMPFragNeeded(gwIP [4]byte, orig []byte, origIHL int, nextHopMTU uint16) []byte {
	quoteLen := origIHL + 8
	if quoteLen > len(orig) {
		quoteLen = len(orig)
	}
	totalLen := 20 + 8 + quoteLen
	out := make([]byte, totalLen)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	out[8] = 64
	out[9] = protoICMP
	copy(out[12:16], gwIP[:])
	copy(out[16:20], orig[12:16])
	binary.BigEndian.PutUint16(out[10:12], ipv4HeaderChecksum(out[:20]))

	out[20] = icmpTypeDestUnreachable
	out[21] = icmpCodeFragNeeded
	binary.BigEndian.PutUint16(out[26:28], nextHopMTU)
	copy(out[28:], orig[:quoteLen])
	binary.BigEndian.PutUint16(out[22:24], icmpChecksum(out[20:]))
	return out
}
