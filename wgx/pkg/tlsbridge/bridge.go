package tlsbridge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
)

const (
	wsPingInterval = 25 * time.Second
	wsReadTimeout  = 75 * time.Second
	udpBufSize     = 65536
)

// SessionInfo describes one active server-side :443 TLS/WebSocket tunnel session.
type SessionInfo struct {
	PeerName   string    `json:"peerName"`
	RemoteAddr string    `json:"remoteAddr"`
	LocalPort  uint16    `json:"localPort"`
	StartedAt  time.Time `json:"startedAt"`
}

// ServerBridge upgrades authenticated HTTPS requests into binary WebSocket tunnels
// and bridges each client stream to a dedicated local loopback UDP socket talking to
// the server's WireGuard backend (127.0.0.1:<wgPort>).
type ServerBridge struct {
	targetAddrFn func() (*net.UDPAddr, error)
	logf         func(level, msg string)

	mu       sync.RWMutex
	sessions map[uint16]*serverSession
	closed   bool
}

type serverSession struct {
	info      SessionInfo
	ws        *WSConn
	localConn *net.UDPConn
}

// NewServerBridge creates a ServerBridge resolving the local WireGuard UDP address via targetAddrFn.
func NewServerBridge(targetAddrFn func() (*net.UDPAddr, error), logf func(level, msg string)) *ServerBridge {
	if logf == nil {
		logf = func(string, string) {}
	}
	return &ServerBridge{
		targetAddrFn: targetAddrFn,
		logf:         logf,
		sessions:     make(map[uint16]*serverSession),
	}
}

// ActiveCount returns the number of currently connected :443 TLS tunnel clients.
func (b *ServerBridge) ActiveCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.sessions)
}

// LookupByLocalPort resolves a WireGuardNT loopback peer port back to its :443 TLS session metadata.
func (b *ServerBridge) LookupByLocalPort(localPort uint16) (SessionInfo, bool) {
	b.mu.RLock()
	s, ok := b.sessions[localPort]
	b.mu.RUnlock()
	if !ok || s == nil {
		return SessionInfo{}, false
	}
	return s.info, true
}

// Close forcefully closes all active :443 TLS tunnel sessions.
func (b *ServerBridge) Close() error {
	b.mu.Lock()
	b.closed = true
	list := make([]*serverSession, 0, len(b.sessions))
	for _, s := range b.sessions {
		list = append(list, s)
	}
	clear(b.sessions)
	b.mu.Unlock()

	for _, s := range list {
		_ = s.ws.Close()
		_ = s.localConn.Close()
	}
	return nil
}

// ServeAuthenticatedUpgrade completes the RFC 6455 handshake on an already-authenticated HTTP/1.1
// request and relays WireGuard UDP datagrams over the hijacked TLS connection until EOF.
func (b *ServerBridge) ServeAuthenticatedUpgrade(w http.ResponseWriter, r *http.Request, peerName string) {
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	targetAddr, err := b.targetAddrFn()
	if err != nil || targetAddr == nil || targetAddr.Port <= 0 {
		http.Error(w, "backend unavailable", http.StatusServiceUnavailable)
		return
	}

	localConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, targetAddr)
	if err != nil {
		http.Error(w, "backend dial failed", http.StatusServiceUnavailable)
		return
	}
	_ = localConn.SetReadBuffer(2 << 20)
	_ = localConn.SetWriteBuffer(2 << 20)

	rawConn, rw, err := hj.Hijack()
	if err != nil {
		_ = localConn.Close()
		return
	}
	setTCPNoDelay(rawConn)

	acceptKey := ComputeAcceptKey(secKey)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		acceptKey,
	)
	if _, err := rw.WriteString(resp); err != nil {
		_ = rawConn.Close()
		_ = localConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = rawConn.Close()
		_ = localConn.Close()
		return
	}

	ws := NewWSConn(rawConn, rw.Reader, false)
	localPort := uint16(localConn.LocalAddr().(*net.UDPAddr).Port)
	sess := &serverSession{
		info: SessionInfo{
			PeerName:   peerName,
			RemoteAddr: r.RemoteAddr,
			LocalPort:  localPort,
			StartedAt:  time.Now().UTC(),
		},
		ws:        ws,
		localConn: localConn,
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = ws.Close()
		_ = localConn.Close()
		return
	}
	b.sessions[localPort] = sess
	b.mu.Unlock()

	b.logf("INFO", fmt.Sprintf("TLS-443 tunnel connected: peer=%s remote=%s local=127.0.0.1:%d -> %s",
		peerName, r.RemoteAddr, localPort, targetAddr))

	defer func() {
		b.mu.Lock()
		delete(b.sessions, localPort)
		b.mu.Unlock()
		_ = ws.Close()
		_ = localConn.Close()
		b.logf("INFO", fmt.Sprintf("TLS-443 tunnel closed: peer=%s remote=%s", peerName, r.RemoteAddr))
	}()

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			close(stopCh)
			_ = ws.Close()
			_ = localConn.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// UDP (WireGuardNT) -> WebSocket client
	go func() {
		defer wg.Done()
		defer stop()
		buf := make([]byte, udpBufSize)
		for {
			n, rErr := localConn.Read(buf)
			if rErr != nil {
				return
			}
			if n < 32 {
				continue
			}
			if wErr := ws.WriteBinary(buf[:n]); wErr != nil {
				return
			}
		}
	}()

	// Periodic WebSocket Ping keepalive so middleboxes / NAT do not drop idle TCP 443 streams.
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(wsPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if err := ws.WritePing(nil); err != nil {
					stop()
					return
				}
			}
		}
	}()

	// WebSocket client -> UDP (WireGuardNT)
	for {
		_ = ws.SetReadDeadline(time.Now().Add(wsReadTimeout))
		pkt, rErr := ws.ReadBinary()
		if rErr != nil {
			break
		}
		if len(pkt) < 32 {
			continue
		}
		if _, wErr := localConn.Write(pkt); wErr != nil {
			break
		}
	}

	stop()
	wg.Wait()
}

// ClientConfig configures a client-side :443 TLS/WebSocket tunnel bridge.
type ClientConfig struct {
	RendezvousURL string
	ServerIP      netip.Addr // Pre-resolved bypass IPv4 address (zero DNS lookup while tunnel is active!)
	SNI           string
	Pins          []string
	ClientPriv    proto.Key
	ServerPub     proto.Key
	PSK           proto.Key
	Logf          func(level, msg string)
}

// ClientBridge exposes a stable 127.0.0.1:<localPort> UDP socket for the client's WireGuard
// engine and carries all WireGuard datagrams over an authenticated RFC 6455 WebSocket/TLS
// connection to the server's :443 rendezvous port with automatic reconnection.
type ClientBridge struct {
	cfg       ClientConfig
	targetTCP string
	hostHdr   string
	sniHost   string
	reqPath   string
	logf      func(level, msg string)

	localConn *net.UDPConn

	wgPeerMu sync.RWMutex
	wgPeer   *net.UDPAddr

	wsMu      sync.RWMutex
	activeWS  *WSConn
	connected atomic.Bool

	cancel context.CancelFunc
	closed atomic.Bool
	wg     sync.WaitGroup
}

// NewClientBridge binds 127.0.0.1:0 and immediately attempts to connect to the server's :443 TLS tunnel.
// Even if the first dial fails, the background loop continues reconnecting until Close is called.
func NewClientBridge(cfg ClientConfig) (*ClientBridge, error) {
	if !cfg.ServerIP.IsValid() || !cfg.ServerIP.Is4() {
		return nil, errors.New("valid IPv4 ServerIP is required for TLS bridge")
	}
	parsed, err := url.Parse(strings.TrimSpace(cfg.RendezvousURL))
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid RendezvousURL %q", cfg.RendezvousURL)
	}
	port := parsed.Port()
	if port == "" {
		if strings.EqualFold(parsed.Scheme, "http") {
			port = "80"
		} else {
			port = "443"
		}
	}
	sni := strings.TrimSpace(cfg.SNI)
	if sni == "" {
		sni = parsed.Hostname()
	}
	hostHdr := parsed.Host
	if strings.TrimSpace(cfg.SNI) != "" {
		if port == "443" {
			hostHdr = strings.TrimSpace(cfg.SNI)
		} else {
			hostHdr = net.JoinHostPort(strings.TrimSpace(cfg.SNI), port)
		}
	}
	reqPath := parsed.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, string) {}
	}

	localConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, fmt.Errorf("listen local TLS bridge UDP: %w", err)
	}
	_ = localConn.SetReadBuffer(2 << 20)
	_ = localConn.SetWriteBuffer(2 << 20)

	ctx, cancel := context.WithCancel(context.Background())
	cb := &ClientBridge{
		cfg:       cfg,
		targetTCP: net.JoinHostPort(cfg.ServerIP.String(), port),
		hostHdr:   hostHdr,
		sniHost:   sni,
		reqPath:   reqPath,
		logf:      logf,
		localConn: localConn,
		cancel:    cancel,
	}

	cb.wg.Add(2)
	go cb.localUDPReadLoop()
	go cb.sessionLoop(ctx)
	return cb, nil
}

// LocalAddrPort returns the loopback 127.0.0.1:<port> address for WireGuardNT / libwg-go.
func (c *ClientBridge) LocalAddrPort() netip.AddrPort {
	return c.localConn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Connected reports whether the :443 TLS/WebSocket stream is currently up.
func (c *ClientBridge) Connected() bool {
	return c.connected.Load()
}

// WaitConnected waits up to timeout for the initial :443 TLS/WebSocket handshake to succeed.
func (c *ClientBridge) WaitConnected(ctx context.Context, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if c.connected.Load() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

// Close shuts down the local UDP listener and active TLS/WebSocket session.
func (c *ClientBridge) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	_ = c.localConn.Close()

	c.wsMu.Lock()
	ws := c.activeWS
	c.activeWS = nil
	c.wsMu.Unlock()
	if ws != nil {
		_ = ws.WriteClose()
		_ = ws.Close()
	}
	c.connected.Store(false)
	c.wg.Wait()
	return nil
}

func (c *ClientBridge) localUDPReadLoop() {
	defer c.wg.Done()
	buf := make([]byte, udpBufSize)
	for {
		n, src, err := c.localConn.ReadFromUDP(buf)
		if err != nil {
			if c.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n < 32 || src == nil {
			continue
		}
		c.wgPeerMu.Lock()
		c.wgPeer = &net.UDPAddr{IP: append(net.IP(nil), src.IP...), Port: src.Port}
		c.wgPeerMu.Unlock()

		c.wsMu.RLock()
		ws := c.activeWS
		c.wsMu.RUnlock()
		if ws != nil {
			if wErr := ws.WriteBinary(buf[:n]); wErr != nil {
				_ = ws.Close()
			}
		}
	}
}

func (c *ClientBridge) sessionLoop(ctx context.Context) {
	defer c.wg.Done()
	backoff := 1 * time.Second
	const maxBackoff = 15 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		ws, err := c.dialUpgrade(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			c.logf("WARN", fmt.Sprintf("TLS-443 tunnel dial %s failed (%v); retry in %s", c.targetTCP, err, backoff))
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = 1 * time.Second
		c.wsMu.Lock()
		c.activeWS = ws
		c.wsMu.Unlock()
		c.connected.Store(true)
		c.logf("INFO", fmt.Sprintf("TLS-443 tunnel established to %s (sni=%s)", c.targetTCP, c.sniHost))

		pingStop := make(chan struct{})
		go func(w *WSConn) {
			ticker := time.NewTicker(wsPingInterval)
			defer ticker.Stop()
			for {
				select {
				case <-pingStop:
					return
				case <-ctx.Done():
					_ = w.Close()
					return
				case <-ticker.C:
					if err := w.WritePing(nil); err != nil {
						_ = w.Close()
						return
					}
				}
			}
		}(ws)

		for {
			_ = ws.SetReadDeadline(time.Now().Add(wsReadTimeout))
			pkt, rErr := ws.ReadBinary()
			if rErr != nil {
				break
			}
			if len(pkt) < 32 {
				continue
			}
			c.wgPeerMu.RLock()
			dst := c.wgPeer
			c.wgPeerMu.RUnlock()
			if dst != nil {
				_, _ = c.localConn.WriteToUDP(pkt, dst)
			}
		}

		close(pingStop)
		c.connected.Store(false)
		c.wsMu.Lock()
		if c.activeWS == ws {
			c.activeWS = nil
		}
		c.wsMu.Unlock()
		_ = ws.Close()

		if ctx.Err() != nil {
			return
		}
		c.logf("WARN", "TLS-443 tunnel stream disconnected; reconnecting")
	}
}

func (c *ClientBridge) dialUpgrade(ctx context.Context) (*WSConn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	d := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
	rawTCP, err := d.DialContext(dialCtx, "tcp4", c.targetTCP)
	if err != nil {
		return nil, err
	}
	setTCPNoDelay(rawTCP)

	tlsCfg := tlsmanager.ClientTLSConfig(c.sniHost, c.cfg.Pins)
	// Force HTTP/1.1 ALPN so Go's net/http server allows http.Hijacker for RFC 6455 WebSocket upgrade.
	tlsCfg.NextProtos = []string{"http/1.1"}
	tlsConn := tls.Client(rawTCP, tlsCfg)
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = rawTCP.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}

	form, err := proto.BuildForm(c.cfg.ClientPriv, c.cfg.ServerPub, c.cfg.PSK, "", time.Now().UTC())
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	wsKey, err := GenerateWebSocketKey()
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	reqStr := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Wgx-Pub: %s\r\nX-Wgx-Ts: %s\r\nX-Wgx-Nonce: %s\r\nX-Wgx-Token: %s\r\n\r\n",
		c.reqPath,
		c.hostHdr,
		wsKey,
		form.Get("pubkey"),
		form.Get("ts"),
		form.Get("nonce"),
		form.Get("token"),
	)
	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("write upgrade request: %w", err)
	}

	br := bufio.NewReaderSize(tlsConn, 32*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("server rejected TLS-443 upgrade (HTTP %d)", resp.StatusCode)
	}
	expectedAccept := ComputeAcceptKey(wsKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		_ = tlsConn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept from server")
	}

	_ = tlsConn.SetDeadline(time.Time{})
	return NewWSConn(tlsConn, br, true), nil
}

func setTCPNoDelay(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		return
	}
	if tlsC, ok := conn.(*tls.Conn); ok {
		if tc, ok := tlsC.NetConn().(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
	}
}
