package server

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wgx/pkg/proto"
)

const (
	timestampToleranceSec int64  = 60
	nonceTTLSec           int64  = 300
	maxNonceEntries              = 10000
	maxRendezvousBody            = 4096
	minActiveGateRxBytes  uint64 = 1024
)

type peerTrafficSnapshot struct {
	lastRx        uint64
	lastGrowthAt  time.Time
	lastHandshake time.Time
}

// RendezvousService handles HTTPS decoy responses, authenticated peer port lookups,
// and 4-layer anti-storm UDP port rotation.
type RendezvousService struct {
	store       *StateStore
	tunnel      TunnelBackend
	logs        *LogBuffer
	portChecker PortChecker
	now         func() time.Time
	randIntn    func(int) int
	wsHandler   func(w http.ResponseWriter, r *http.Request, peer PeerRecord)

	rotMu        sync.Mutex
	replayMu     sync.Mutex
	nonces       map[string]int64
	peerReportAt map[string]int64
	peerTraffic  map[string]peerTrafficSnapshot
}

// NewRendezvousService constructs a RendezvousService with production defaults.
func NewRendezvousService(store *StateStore, tunnel TunnelBackend, logs *LogBuffer) *RendezvousService {
	return &RendezvousService{
		store:        store,
		tunnel:       tunnel,
		logs:         logs,
		portChecker:  DefaultUDPPortChecker,
		now:          func() time.Time { return time.Now().UTC() },
		randIntn:     cryptoRandIntn,
		nonces:       make(map[string]int64),
		peerReportAt: make(map[string]int64),
		peerTraffic:  make(map[string]peerTrafficSnapshot),
	}
}

// SetWebSocketHandler registers an authenticated handler invoked when a client sends
// a valid RFC 6455 WebSocket upgrade request with WGX HMAC-SHA256 headers on "/".
func (s *RendezvousService) SetWebSocketHandler(fn func(w http.ResponseWriter, r *http.Request, peer PeerRecord)) {
	s.wsHandler = fn
}

// ServeHTTP serves GET/HEAD decoy pages and authenticated POST port lookup/rotation requests on "/".
func (s *RendezvousService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	st := s.store.Snapshot()

	// Authenticated RFC 6455 WebSocket upgrade on "/" for :443 TLS tunnel fallback.
	// Unauthenticated requests fall through silently to the normal HTTP 200 decoy page (zero oracle).
	if r.Method == http.MethodGet && s.wsHandler != nil && strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		if peer, ok := s.authenticateHeaders(st, r); ok {
			s.wsHandler(w, r, peer)
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(proto.RenderPage(st.PageTemplate, 0, 0, 0)))
		}
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRendezvousBody)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(proto.RenderPage(st.PageTemplate, 0, 0, 0)))
		return
	}

	peer, ok := s.authenticatePost(st, r)
	if !ok {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(proto.RenderPage(st.PageTemplate, 0, 0, 0)))
		return
	}

	stateVal := strings.ToLower(strings.TrimSpace(r.PostForm.Get("state")))
	if stateVal != "down" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(proto.RenderPage(st.PageTemplate, st.CurrentPort, st.Epoch, 0)))
		return
	}

	port, epoch, retrySec := s.handleDownReport(peer)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(proto.RenderPage(st.PageTemplate, port, epoch, retrySec)))
}

func (s *RendezvousService) authenticatePost(st ServerState, r *http.Request) (PeerRecord, bool) {
	return s.authenticateFields(
		st,
		strings.TrimSpace(r.PostForm.Get("pubkey")),
		strings.TrimSpace(r.PostForm.Get("ts")),
		strings.TrimSpace(r.PostForm.Get("nonce")),
		strings.TrimSpace(r.PostForm.Get("token")),
	)
}

func (s *RendezvousService) authenticateHeaders(st ServerState, r *http.Request) (PeerRecord, bool) {
	return s.authenticateFields(
		st,
		strings.TrimSpace(r.Header.Get("X-Wgx-Pub")),
		strings.TrimSpace(r.Header.Get("X-Wgx-Ts")),
		strings.TrimSpace(r.Header.Get("X-Wgx-Nonce")),
		strings.TrimSpace(r.Header.Get("X-Wgx-Token")),
	)
}

func (s *RendezvousService) authenticateFields(st ServerState, pubB64, tsStr, nonce, token string) (PeerRecord, bool) {
	if pubB64 == "" || tsStr == "" || token == "" || len(nonce) < 8 || len(nonce) > 128 {
		return PeerRecord{}, false
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return PeerRecord{}, false
	}
	nowUnix := s.now().Unix()
	diff := nowUnix - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > timestampToleranceSec {
		return PeerRecord{}, false
	}

	peer, found := s.store.FindEnabledPeerByPubKey(pubB64)
	if !found {
		return PeerRecord{}, false
	}

	serverPriv, err := proto.ParseKeyBase64(st.ServerPrivateKey)
	if err != nil {
		return PeerRecord{}, false
	}
	peerPub, err := proto.ParseKeyBase64(peer.PublicKey)
	if err != nil {
		return PeerRecord{}, false
	}
	var peerPSK proto.Key
	if strings.TrimSpace(peer.PresharedKey) != "" {
		peerPSK, err = proto.ParseKeyBase64(peer.PresharedKey)
		if err != nil {
			return PeerRecord{}, false
		}
	}

	secret, err := proto.DeriveSharedSecret(serverPriv, peerPub, peerPSK)
	if err != nil {
		return PeerRecord{}, false
	}
	if !proto.VerifyToken(secret, peer.PublicKey, ts, nonce, token) {
		return PeerRecord{}, false
	}

	if !s.recordNonce(peer.PublicKey+"|"+nonce, nowUnix) {
		return PeerRecord{}, false
	}
	return peer, true
}

func (s *RendezvousService) recordNonce(key string, nowUnix int64) bool {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()

	for k, exp := range s.nonces {
		if exp <= nowUnix {
			delete(s.nonces, k)
		}
	}
	if _, exists := s.nonces[key]; exists {
		return false
	}
	if len(s.nonces) >= maxNonceEntries {
		// Evict expired or arbitrary excess entries so replay table remains bounded.
		for k := range s.nonces {
			delete(s.nonces, k)
			if len(s.nonces) < maxNonceEntries {
				break
			}
		}
	}
	s.nonces[key] = nowUnix + nonceTTLSec
	return true
}

func (s *RendezvousService) handleDownReport(peer PeerRecord) (port uint16, epoch int64, retrySec int) {
	s.rotMu.Lock()
	defer s.rotMu.Unlock()

	st := s.store.Snapshot()
	nowTime := s.now()
	nowUnix := nowTime.Unix()

	reportingKey, err := proto.ParseKeyBase64(peer.PublicKey)
	if err != nil {
		return st.CurrentPort, st.Epoch, 0
	}

	// Layer 1: Active peer health gate. Do NOT consume global cooldown or per-peer cooldown when another peer is healthy.
	// Require both a recent handshake AND real post-handshake RX traffic (prevents DPI handshake-only traps
	// where 148B/92B handshakes succeed with ~180-532B transferred but all subsequent UDP data is blackholed).
	if st.ActiveGateEnabled && s.tunnel != nil {
		if devStatus, statusErr := s.tunnel.Status(); statusErr == nil {
			gateWindow := time.Duration(st.ActiveGateSec) * time.Second
			for _, ps := range devStatus.Peers {
				if ps.PublicKey.Equal(reportingKey) || !ps.HasHandshake {
					continue
				}
				age := nowTime.Sub(ps.LastHandshake)
				if age < 0 {
					age = 0
				}
				if age > gateWindow {
					continue
				}
				pkStr := ps.PublicKey.Base64()
				prev, seen := s.peerTraffic[pkStr]
				cur := prev
				if !seen {
					cur = peerTrafficSnapshot{
						lastRx:        ps.RxBytes,
						lastGrowthAt:  nowTime,
						lastHandshake: ps.LastHandshake,
					}
				} else {
					if ps.RxBytes > prev.lastRx {
						cur.lastRx = ps.RxBytes
						cur.lastGrowthAt = nowTime
					} else if ps.RxBytes < prev.lastRx {
						// Counter reset (adapter restart).
						cur.lastRx = ps.RxBytes
						cur.lastGrowthAt = nowTime
					}
					if ps.LastHandshake.After(prev.lastHandshake) {
						cur.lastHandshake = ps.LastHandshake
					}
				}
				s.peerTraffic[pkStr] = cur

				if ps.RxBytes < minActiveGateRxBytes {
					if s.logs != nil {
						s.logs.Info("rendezvous",
							"active-peer gate ignoring handshake-only peer %s (rx=%dB < %dB, hs=%ds ago)",
							shortKey(pkStr), ps.RxBytes, minActiveGateRxBytes, int(age.Seconds()))
					}
					continue
				}
				if seen && nowTime.Sub(cur.lastGrowthAt) > gateWindow {
					if s.logs != nil {
						s.logs.Info("rendezvous",
							"active-peer gate ignoring stalled peer %s (no rx growth for %ds, rx=%dB)",
							shortKey(pkStr), int(nowTime.Sub(cur.lastGrowthAt).Seconds()), ps.RxBytes)
					}
					continue
				}

				if s.logs != nil {
					s.logs.Warn("rendezvous",
						"rotation blocked by active-peer gate: peer %s reported down, but peer %s had handshake %ds ago (rx=%dB)",
						peer.Name, shortKey(pkStr), int(age.Seconds()), ps.RxBytes)
				}
				return st.CurrentPort, st.Epoch, 0
			}
		}
	}

	// Layer 2a: Per-peer cooldown.
	if lastPeerAt, ok := s.peerReportAt[peer.PublicKey]; ok && st.PerPeerCooldownSec > 0 {
		elapsed := nowUnix - lastPeerAt
		if elapsed >= 0 && elapsed < st.PerPeerCooldownSec {
			rem := int(st.PerPeerCooldownSec - elapsed)
			if s.logs != nil {
				s.logs.Info("rendezvous", "peer %s state=down ignored by per-peer cooldown (%ds left)", peer.Name, rem)
			}
			return st.CurrentPort, st.Epoch, rem
		}
	}

	// Layer 2b: Global rotation cooldown.
	if st.LastRotationUnix > 0 && st.RotationCooldownSec > 0 {
		elapsed := nowUnix - st.LastRotationUnix
		if elapsed >= 0 && elapsed < st.RotationCooldownSec {
			rem := int(st.RotationCooldownSec - elapsed)
			if s.logs != nil {
				s.logs.Info("rendezvous", "peer %s state=down ignored by global cooldown (%ds left)", peer.Name, rem)
			}
			return st.CurrentPort, st.Epoch, rem
		}
	}

	// Layer 3 & 4: Pick port, apply to WireGuardNT with readback check, record 24h blacklist, persist atomically.
	_, newPort, newEpoch, rotErr := s.rotateLocked("peer-down:" + peer.Name)
	if rotErr != nil {
		if s.logs != nil {
			s.logs.Error("rendezvous", "port rotation for peer %s failed: %v", peer.Name, rotErr)
		}
		return st.CurrentPort, st.Epoch, 30
	}

	s.peerReportAt[peer.PublicKey] = nowUnix
	return newPort, newEpoch, 0
}

// ForceRotate unconditionally rotates to a free candidate UDP port, bypassing the active-peer gate and cooldowns.
func (s *RendezvousService) ForceRotate(reason string) (oldPort, newPort uint16, epoch int64, err error) {
	s.rotMu.Lock()
	defer s.rotMu.Unlock()
	if strings.TrimSpace(reason) == "" {
		reason = "manual"
	}
	return s.rotateLocked(reason)
}

func (s *RendezvousService) rotateLocked(trigger string) (oldPort, newPort uint16, epoch int64, err error) {
	st := s.store.Snapshot()
	nowUnix := s.now().Unix()
	oldPort = st.CurrentPort

	blockedSet := make(map[uint16]bool, len(st.BlockedPorts))
	for _, p := range st.BlockedPorts {
		blockedSet[p] = true
	}

	// Prune expired blacklist entries.
	activeBad := make(map[uint16]int64, len(st.BadPorts))
	for p, exp := range st.BadPorts {
		if exp > nowUnix {
			activeBad[p] = exp
		}
	}

	checker := s.portChecker
	if checker == nil {
		checker = DefaultUDPPortChecker
	}

	var candidates []uint16
	for portNum := uint32(st.PortPoolStart); portNum <= uint32(st.PortPoolEnd); portNum++ {
		p := uint16(portNum)
		if p == 0 || p == oldPort || blockedSet[p] {
			continue
		}
		if _, isBad := activeBad[p]; isBad {
			continue
		}
		if !checker(p) {
			continue
		}
		candidates = append(candidates, p)
	}

	// Pool exhaustion safety net: evict oldest 24h blacklist entries inside the pool until at least one candidate frees up.
	if len(candidates) == 0 && len(activeBad) > 0 {
		type badEntry struct {
			port uint16
			exp  int64
		}
		sorted := make([]badEntry, 0, len(activeBad))
		for p, exp := range activeBad {
			sorted = append(sorted, badEntry{port: p, exp: exp})
		}
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].exp != sorted[j].exp {
				return sorted[i].exp < sorted[j].exp
			}
			return sorted[i].port < sorted[j].port
		})
		for _, item := range sorted {
			delete(activeBad, item.port)
			if item.port >= st.PortPoolStart && item.port <= st.PortPoolEnd &&
				item.port != oldPort && !blockedSet[item.port] && checker(item.port) {
				candidates = append(candidates, item.port)
				if s.logs != nil {
					s.logs.Warn("rendezvous", "bad-port pool exhausted; evicted oldest blacklisted port %d", item.port)
				}
				break
			}
		}
	}

	if len(candidates) == 0 {
		return oldPort, oldPort, st.Epoch, errors.New("no available UDP ports in configured pool")
	}

	idx := 0
	if len(candidates) > 1 {
		idx = s.randIntn(len(candidates))
		if idx < 0 || idx >= len(candidates) {
			idx = 0
		}
	}
	newPort = candidates[idx]

	if s.tunnel != nil {
		if err := s.tunnel.UpdateListenPort(newPort); err != nil {
			return oldPort, oldPort, st.Epoch, fmt.Errorf("update driver listen port to %d: %w", newPort, err)
		}
		verify, err := s.tunnel.Status()
		if err != nil {
			_ = s.tunnel.UpdateListenPort(oldPort)
			return oldPort, oldPort, st.Epoch, fmt.Errorf("readback driver status after port update: %w", err)
		}
		if verify.ListenPort != newPort {
			_ = s.tunnel.UpdateListenPort(oldPort)
			return oldPort, oldPort, st.Epoch, fmt.Errorf("driver readback listen port %d != expected %d", verify.ListenPort, newPort)
		}
	}

	if oldPort > 0 && st.BadPortTTLSec > 0 {
		activeBad[oldPort] = nowUnix + st.BadPortTTLSec
	}

	updatedState, err := s.store.Update(func(cur *ServerState) error {
		cur.CurrentPort = newPort
		cur.Epoch++
		cur.LastRotationUnix = nowUnix
		cur.BadPorts = activeBad
		return nil
	})
	if err != nil {
		if s.tunnel != nil && oldPort > 0 {
			_ = s.tunnel.UpdateListenPort(oldPort)
		}
		return oldPort, oldPort, st.Epoch, fmt.Errorf("persist rotated port: %w", err)
	}

	if s.logs != nil {
		s.logs.Info("rendezvous", "rotated UDP listen port %d -> %d (epoch=%d, trigger=%s)",
			oldPort, newPort, updatedState.Epoch, trigger)
	}
	return oldPort, newPort, updatedState.Epoch, nil
}

func shortKey(b64 string) string {
	if len(b64) <= 10 {
		return b64
	}
	return b64[:10] + "..."
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return int(time.Now().UnixNano() % int64(n))
	}
	val := binary.BigEndian.Uint64(buf[:])
	// Reject modulo bias for 64-bit random uint.
	limit := math.MaxUint64 - (math.MaxUint64 % uint64(n))
	for val >= limit {
		if _, err := rand.Read(buf[:]); err != nil {
			break
		}
		val = binary.BigEndian.Uint64(buf[:])
	}
	return int(val % uint64(n))
}
