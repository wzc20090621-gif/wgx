package obfs

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// SessionMode describes whether a remote client UDP session uses obfuscated or legacy raw WireGuard.
type SessionMode string

const (
	SessionModeObfs SessionMode = "obfs"
	SessionModeRaw  SessionMode = "raw"

	defaultSessionTTL    = 5 * time.Minute
	defaultReapInterval  = 30 * time.Second
	udpReadBufSize       = 65536
)

// PeerSessionInfo exposes the real remote endpoint and transport mode mapped to a loopback local port.
type PeerSessionInfo struct {
	RemoteAddr netip.AddrPort `json:"remoteAddr"`
	Mode       SessionMode    `json:"mode"`
	LastSeen   time.Time      `json:"lastSeen"`
}

// RelayStats summarizes live traffic counters of a DualModeUDPRelay.
type RelayStats struct {
	ListenPort     uint16 `json:"listenPort"`
	ActiveSessions int    `json:"activeSessions"`
	ObfsSessions   int    `json:"obfsSessions"`
	RawSessions    int    `json:"rawSessions"`
	ObfsPacketsIn  uint64 `json:"obfsPacketsIn"`
	RawPacketsIn   uint64 `json:"rawPacketsIn"`
	DroppedPackets uint64 `json:"droppedPackets"`
}

// RelayConfig configures a server-side DualModeUDPRelay.
type RelayConfig struct {
	ListenAddr     string // e.g. ":22180" or "127.0.0.1:0"
	TargetAddr     *net.UDPAddr
	Codec          *Codec // nil disables obfuscated mode
	AllowLegacyRaw bool   // true allows un-obfuscated v1.0-v1.2 clients on the exact same port
	SessionTTL     time.Duration
	Logf           func(level, msg string)
}

type relaySession struct {
	remoteKey  netip.AddrPort
	remoteAddr *net.UDPAddr
	localConn  *net.UDPConn
	localPort  uint16

	modeMu   sync.RWMutex
	mode     SessionMode
	lastSeen atomic.Int64
	closed   atomic.Bool
}

func (s *relaySession) getMode() SessionMode {
	s.modeMu.RLock()
	defer s.modeMu.RUnlock()
	return s.mode
}

func (s *relaySession) setMode(m SessionMode) {
	s.modeMu.Lock()
	s.mode = m
	s.modeMu.Unlock()
}

// DualModeUDPRelay sits in front of a local WireGuard backend (127.0.0.1:wgInternalPort)
// and transparently demultiplexes BOTH obfuscated WGX-OBFS-v1 clients AND legacy raw WireGuard
// clients on the exact same public UDP port, while supporting zero-downtime port rotation via Rebind.
type DualModeUDPRelay struct {
	targetAddr *net.UDPAddr
	sessionTTL time.Duration
	logf       func(level, msg string)

	policyMu       sync.RWMutex
	codec          *Codec
	allowLegacyRaw bool

	pubMu      sync.RWMutex
	pubConn    *net.UDPConn
	listenPort uint16

	sessMu      sync.RWMutex
	sessions    map[netip.AddrPort]*relaySession
	byLocalPort map[uint16]*relaySession

	obfsPktsIn  atomic.Uint64
	rawPktsIn   atomic.Uint64
	droppedPkts atomic.Uint64

	closed atomic.Bool
	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewDualModeUDPRelay binds ListenAddr and starts forwarding valid obfs/raw packets to TargetAddr.
func NewDualModeUDPRelay(cfg RelayConfig) (*DualModeUDPRelay, error) {
	if cfg.TargetAddr == nil || cfg.TargetAddr.Port <= 0 {
		return nil, errors.New("target WireGuard UDP address is required")
	}
	if cfg.Codec == nil && !cfg.AllowLegacyRaw {
		return nil, errors.New("at least one of Codec or AllowLegacyRaw must be enabled")
	}
	ttl := cfg.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, string) {}
	}

	udpAddr, err := net.ResolveUDPAddr("udp4", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve relay listen addr %q: %w", cfg.ListenAddr, err)
	}
	pubConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen UDP relay on %s: %w", cfg.ListenAddr, err)
	}
	_ = pubConn.SetReadBuffer(4 << 20)
	_ = pubConn.SetWriteBuffer(4 << 20)

	boundPort := uint16(pubConn.LocalAddr().(*net.UDPAddr).Port)
	r := &DualModeUDPRelay{
		targetAddr:     cfg.TargetAddr,
		sessionTTL:     ttl,
		logf:           logf,
		codec:          cfg.Codec,
		allowLegacyRaw: cfg.AllowLegacyRaw,
		pubConn:        pubConn,
		listenPort:     boundPort,
		sessions:       make(map[netip.AddrPort]*relaySession),
		byLocalPort:    make(map[uint16]*relaySession),
		stopCh:         make(chan struct{}),
	}

	r.wg.Add(2)
	go r.readPublicLoop(pubConn)
	go r.reapLoop()
	return r, nil
}

// ListenPort returns the currently bound public UDP port.
func (r *DualModeUDPRelay) ListenPort() uint16 {
	r.pubMu.RLock()
	defer r.pubMu.RUnlock()
	return r.listenPort
}

// ListenAddrPort returns the full bound address:port of the public UDP socket.
func (r *DualModeUDPRelay) ListenAddrPort() netip.AddrPort {
	r.pubMu.RLock()
	conn := r.pubConn
	r.pubMu.RUnlock()
	if conn == nil {
		return netip.AddrPort{}
	}
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return ua.AddrPort()
	}
	return netip.AddrPort{}
}

// TargetAddr returns the local WireGuard backend UDP address.
func (r *DualModeUDPRelay) TargetAddr() *net.UDPAddr {
	return r.targetAddr
}

// UpdatePolicy atomically updates the obfuscation codec and legacy-raw compatibility setting.
func (r *DualModeUDPRelay) UpdatePolicy(codec *Codec, allowLegacyRaw bool) error {
	if codec == nil && !allowLegacyRaw {
		return errors.New("cannot disable both obfuscation and legacy raw mode simultaneously")
	}
	r.policyMu.Lock()
	r.codec = codec
	r.allowLegacyRaw = allowLegacyRaw
	r.policyMu.Unlock()
	return nil
}

// Rebind hot-switches the public UDP socket to newPort without restarting WireGuardNT
// or tearing down existing per-client loopback mappings.
func (r *DualModeUDPRelay) Rebind(newPort uint16) error {
	if r.closed.Load() {
		return errors.New("relay is closed")
	}
	if newPort == 0 {
		return errors.New("newPort must be 1..65535")
	}

	r.pubMu.Lock()
	if r.listenPort == newPort && r.pubConn != nil {
		r.pubMu.Unlock()
		return nil
	}
	// Preserve bind IP (wildcard 0.0.0.0 in production or 127.0.0.1 in loopback tests).
	var bindIP net.IP
	if r.pubConn != nil {
		if ua, ok := r.pubConn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && !ua.IP.IsUnspecified() {
			bindIP = ua.IP
		}
	}
	newConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: int(newPort)})
	if err != nil {
		r.pubMu.Unlock()
		return fmt.Errorf("rebind UDP relay to port %d: %w", newPort, err)
	}
	_ = newConn.SetReadBuffer(4 << 20)
	_ = newConn.SetWriteBuffer(4 << 20)

	oldConn := r.pubConn
	r.pubConn = newConn
	r.listenPort = uint16(newConn.LocalAddr().(*net.UDPAddr).Port)
	r.pubMu.Unlock()

	r.wg.Add(1)
	go r.readPublicLoop(newConn)

	if oldConn != nil {
		_ = oldConn.Close()
	}
	return nil
}

// LookupByLocalPort resolves a loopback peer endpoint port reported by WireGuardNT back to
// the client's real remote IP:port and active transport mode (obfs vs raw).
func (r *DualModeUDPRelay) LookupByLocalPort(localPort uint16) (PeerSessionInfo, bool) {
	r.sessMu.RLock()
	sess, ok := r.byLocalPort[localPort]
	r.sessMu.RUnlock()
	if !ok || sess == nil {
		return PeerSessionInfo{}, false
	}
	return PeerSessionInfo{
		RemoteAddr: sess.remoteKey,
		Mode:       sess.getMode(),
		LastSeen:   time.Unix(0, sess.lastSeen.Load()).UTC(),
	}, true
}

// Stats returns live counts of active obfs/raw sessions and packet counters.
func (r *DualModeUDPRelay) Stats() RelayStats {
	r.sessMu.RLock()
	total := len(r.sessions)
	obfsCount := 0
	rawCount := 0
	for _, s := range r.sessions {
		if s.getMode() == SessionModeObfs {
			obfsCount++
		} else {
			rawCount++
		}
	}
	r.sessMu.RUnlock()

	return RelayStats{
		ListenPort:     r.ListenPort(),
		ActiveSessions: total,
		ObfsSessions:   obfsCount,
		RawSessions:    rawCount,
		ObfsPacketsIn:  r.obfsPktsIn.Load(),
		RawPacketsIn:   r.rawPktsIn.Load(),
		DroppedPackets: r.droppedPkts.Load(),
	}
}

// Close shuts down the public socket, all per-client loopback sockets, and background goroutines.
func (r *DualModeUDPRelay) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(r.stopCh)

	r.pubMu.Lock()
	pub := r.pubConn
	r.pubConn = nil
	r.pubMu.Unlock()
	if pub != nil {
		_ = pub.Close()
	}

	r.sessMu.Lock()
	all := make([]*relaySession, 0, len(r.sessions))
	for _, s := range r.sessions {
		all = append(all, s)
	}
	clear(r.sessions)
	clear(r.byLocalPort)
	r.sessMu.Unlock()

	for _, s := range all {
		s.closed.Store(true)
		_ = s.localConn.Close()
	}

	r.wg.Wait()
	return nil
}

func (r *DualModeUDPRelay) readPublicLoop(conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, udpReadBufSize)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if r.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// On Windows, ICMP Port Unreachable can surface as WSAECONNRESET on UDP sockets; ignore and continue.
			continue
		}
		if n < MinWGPayloadSize || remoteAddr == nil {
			r.droppedPkts.Add(1)
			continue
		}
		pkt := buf[:n]

		r.policyMu.RLock()
		codec := r.codec
		allowRaw := r.allowLegacyRaw
		r.policyMu.RUnlock()

		var (
			rawWG []byte
			mode  SessionMode
		)
		if codec != nil {
			if unwrapped, ok := codec.Unwrap(pkt); ok {
				rawWG = unwrapped
				mode = SessionModeObfs
				r.obfsPktsIn.Add(1)
			}
		}
		if rawWG == nil {
			if allowRaw && IsRawWireGuardPacket(pkt) {
				rawWG = pkt
				mode = SessionModeRaw
				r.rawPktsIn.Add(1)
			} else {
				r.droppedPkts.Add(1)
				continue
			}
		}

		sess, err := r.getOrCreateSession(remoteAddr, mode)
		if err != nil {
			continue
		}
		_, _ = sess.localConn.Write(rawWG)
	}
}

func (r *DualModeUDPRelay) getOrCreateSession(remoteAddr *net.UDPAddr, mode SessionMode) (*relaySession, error) {
	key := remoteAddr.AddrPort()
	nowNano := time.Now().UnixNano()

	r.sessMu.RLock()
	sess, ok := r.sessions[key]
	r.sessMu.RUnlock()
	if ok && sess != nil && !sess.closed.Load() {
		sess.lastSeen.Store(nowNano)
		if sess.getMode() != mode {
			sess.setMode(mode)
		}
		return sess, nil
	}

	localConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, r.targetAddr)
	if err != nil {
		return nil, err
	}
	_ = localConn.SetReadBuffer(2 << 20)
	_ = localConn.SetWriteBuffer(2 << 20)
	localPort := uint16(localConn.LocalAddr().(*net.UDPAddr).Port)

	r.sessMu.Lock()
	if r.closed.Load() {
		r.sessMu.Unlock()
		_ = localConn.Close()
		return nil, errors.New("relay closed")
	}
	if existing, exists := r.sessions[key]; exists && !existing.closed.Load() {
		r.sessMu.Unlock()
		_ = localConn.Close()
		existing.lastSeen.Store(nowNano)
		existing.setMode(mode)
		return existing, nil
	}
	addrCopy := &net.UDPAddr{IP: append(net.IP(nil), remoteAddr.IP...), Port: remoteAddr.Port, Zone: remoteAddr.Zone}
	sess = &relaySession{
		remoteKey:  key,
		remoteAddr: addrCopy,
		localConn:  localConn,
		localPort:  localPort,
		mode:       mode,
	}
	sess.lastSeen.Store(nowNano)
	r.sessions[key] = sess
	r.byLocalPort[localPort] = sess
	r.sessMu.Unlock()

	r.wg.Add(1)
	go r.readLocalLoop(sess)
	return sess, nil
}

func (r *DualModeUDPRelay) readLocalLoop(sess *relaySession) {
	defer r.wg.Done()
	buf := make([]byte, udpReadBufSize)
	for {
		n, err := sess.localConn.Read(buf)
		if err != nil {
			if sess.closed.Load() || r.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < MinWGPayloadSize {
			continue
		}
		sess.lastSeen.Store(time.Now().UnixNano())

		payload := buf[:n]
		if sess.getMode() == SessionModeObfs {
			r.policyMu.RLock()
			codec := r.codec
			r.policyMu.RUnlock()
			if codec == nil {
				continue
			}
			wrapped, wErr := codec.Wrap(payload)
			if wErr != nil {
				continue
			}
			payload = wrapped
		}

		r.pubMu.RLock()
		pub := r.pubConn
		r.pubMu.RUnlock()
		if pub != nil {
			_, _ = pub.WriteToUDP(payload, sess.remoteAddr)
		}
	}
}

func (r *DualModeUDPRelay) reapLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(defaultReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.stopCh:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-r.sessionTTL).UnixNano()
			var expired []*relaySession

			r.sessMu.Lock()
			for k, s := range r.sessions {
				if s.lastSeen.Load() < cutoff {
					delete(r.sessions, k)
					delete(r.byLocalPort, s.localPort)
					expired = append(expired, s)
				}
			}
			r.sessMu.Unlock()

			for _, s := range expired {
				s.closed.Store(true)
				_ = s.localConn.Close()
			}
		}
	}
}

// ClientObfsProxy runs a local loopback UDP endpoint (127.0.0.1:ephemeral) for the client
// WireGuard engine, wrapping all outbound packets with WGX-OBFS-v1 (plus pre-handshake junk burst)
// and unwrapping replies from the server.
type ClientObfsProxy struct {
	codec     *Codec
	localConn *net.UDPConn
	remoteMu  sync.RWMutex
	remote    *net.UDPAddr
	remoteCon *net.UDPConn

	wgPeerMu sync.RWMutex
	wgPeer   *net.UDPAddr

	closed atomic.Bool
	wg     sync.WaitGroup
}

// NewClientObfsProxy binds 127.0.0.1:0 and opens an outbound IPv4 UDP socket toward remoteAddr.
func NewClientObfsProxy(codec *Codec, remoteAddr netip.AddrPort) (*ClientObfsProxy, error) {
	if codec == nil {
		return nil, errors.New("obfs codec is required")
	}
	if !remoteAddr.IsValid() || remoteAddr.Port() == 0 {
		return nil, errors.New("valid remote server addr:port is required")
	}

	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, fmt.Errorf("listen local obfs proxy: %w", err)
	}
	remoteConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = localConn.Close()
		return nil, fmt.Errorf("listen outbound obfs UDP: %w", err)
	}
	_ = localConn.SetReadBuffer(2 << 20)
	_ = localConn.SetWriteBuffer(2 << 20)
	_ = remoteConn.SetReadBuffer(2 << 20)
	_ = remoteConn.SetWriteBuffer(2 << 20)

	p := &ClientObfsProxy{
		codec:     codec,
		localConn: localConn,
		remoteCon: remoteConn,
		remote:    net.UDPAddrFromAddrPort(remoteAddr),
	}

	p.wg.Add(2)
	go p.localToRemoteLoop()
	go p.remoteToLocalLoop()
	return p, nil
}

// LocalAddrPort returns the loopback 127.0.0.1:<port> address that WireGuard should set as peer endpoint.
func (p *ClientObfsProxy) LocalAddrPort() netip.AddrPort {
	return p.localConn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// UpdateRemote hot-swaps the remote server IP:port (e.g., after UDP port rotation) and sends a junk burst.
func (p *ClientObfsProxy) UpdateRemote(remoteAddr netip.AddrPort) error {
	if p.closed.Load() {
		return errors.New("client obfs proxy is closed")
	}
	if !remoteAddr.IsValid() || remoteAddr.Port() == 0 {
		return errors.New("invalid remote server addr:port")
	}
	p.remoteMu.Lock()
	p.remote = net.UDPAddrFromAddrPort(remoteAddr)
	p.remoteMu.Unlock()
	p.SendJunkBurst()
	return nil
}

// SendJunkBurst transmits Jc random-length junk UDP packets to warm/confuse DPI before handshake.
func (p *ClientObfsProxy) SendJunkBurst() {
	if p.closed.Load() || p.codec == nil {
		return
	}
	jc := p.codec.JunkCount()
	if jc <= 0 {
		return
	}
	p.remoteMu.RLock()
	dst := p.remote
	p.remoteMu.RUnlock()
	if dst == nil {
		return
	}
	for i := 0; i < jc; i++ {
		if junk, err := p.codec.MakeJunkPacket(); err == nil {
			_, _ = p.remoteCon.WriteToUDP(junk, dst)
		}
	}
}

// Close shuts down the local and outbound UDP sockets.
func (p *ClientObfsProxy) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = p.localConn.Close()
	_ = p.remoteCon.Close()
	p.wg.Wait()
	return nil
}

func (p *ClientObfsProxy) localToRemoteLoop() {
	defer p.wg.Done()
	buf := make([]byte, udpReadBufSize)
	for {
		n, src, err := p.localConn.ReadFromUDP(buf)
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < MinWGPayloadSize || src == nil {
			continue
		}
		p.wgPeerMu.Lock()
		p.wgPeer = &net.UDPAddr{IP: append(net.IP(nil), src.IP...), Port: src.Port}
		p.wgPeerMu.Unlock()

		// Send a small junk burst right before WireGuard Handshake Initiation (type 1, 148B).
		if n == 148 && buf[0] == 1 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
			p.SendJunkBurst()
		}

		wrapped, wErr := p.codec.Wrap(buf[:n])
		if wErr != nil {
			continue
		}
		p.remoteMu.RLock()
		dst := p.remote
		p.remoteMu.RUnlock()
		if dst != nil {
			_, _ = p.remoteCon.WriteToUDP(wrapped, dst)
		}
	}
}

func (p *ClientObfsProxy) remoteToLocalLoop() {
	defer p.wg.Done()
	buf := make([]byte, udpReadBufSize)
	for {
		n, _, err := p.remoteCon.ReadFromUDP(buf)
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		rawWG, ok := p.codec.Unwrap(buf[:n])
		if !ok {
			continue
		}
		p.wgPeerMu.RLock()
		dst := p.wgPeer
		p.wgPeerMu.RUnlock()
		if dst != nil {
			_, _ = p.localConn.WriteToUDP(rawWG, dst)
		}
	}
}
