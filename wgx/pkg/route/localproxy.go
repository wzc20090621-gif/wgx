package route

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const localProxyDialTimeout = 10 * time.Second

// LocalProxyConfig configures the optional mixed SOCKS5 + HTTP proxy listener.
type LocalProxyConfig struct {
	ListenAddr  string
	Mode        string // "auto", "tunnel", or "direct"
	CustomMode  CustomMode
	Matcher     *DomainMatcher
	CustomCIDRs []netip.Prefix
	DirectDial  func(ctx context.Context, network, addr string) (net.Conn, error)
	TunnelDial  func(ctx context.Context, network, addr string) (net.Conn, error)
	OnLog       func(level, msg string)
}

// LocalProxy accepts both SOCKS5 and HTTP proxy connections on one TCP port and dials
// upstream targets via direct or tunnel dialers based on configured split rules.
type LocalProxy struct {
	mu  sync.RWMutex
	cfg LocalProxyConfig

	ln     net.Listener
	wg     sync.WaitGroup
	stopCh chan struct{}
}

// NewLocalProxy constructs a LocalProxy with sensible defaults.
func NewLocalProxy(cfg LocalProxyConfig) *LocalProxy {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:10808"
	}
	if strings.TrimSpace(cfg.Mode) == "" {
		cfg.Mode = "auto"
	}
	if cfg.CustomMode == "" {
		cfg.CustomMode = CustomModeBypass
	}
	return &LocalProxy{cfg: cfg}
}

// Start binds the TCP listener and begins accepting proxy clients.
func (p *LocalProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln != nil {
		return errors.New("local proxy already started")
	}
	ln, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen local proxy %s: %w", p.cfg.ListenAddr, err)
	}
	p.ln = ln
	p.stopCh = make(chan struct{})
	p.wg.Add(1)
	go p.acceptLoop(ln, p.stopCh)
	return nil
}

// Stop closes the TCP listener cleanly.
func (p *LocalProxy) Stop() error {
	p.mu.Lock()
	ln := p.ln
	stopCh := p.stopCh
	p.ln = nil
	p.stopCh = nil
	p.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	p.wg.Wait()
	return nil
}

// Addr returns the bound TCP address, or empty string if stopped.
func (p *LocalProxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// UpdateConfig hot-updates proxy routing mode and matchers without restarting the TCP listener.
func (p *LocalProxy) UpdateConfig(mode string, customMode CustomMode, matcher *DomainMatcher, cidrs []netip.Prefix) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if mode != "" {
		p.cfg.Mode = mode
	}
	if customMode != "" {
		p.cfg.CustomMode = customMode
	}
	p.cfg.Matcher = matcher
	p.cfg.CustomCIDRs = append([]netip.Prefix(nil), cidrs...)
}

func (p *LocalProxy) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer p.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.handleConn(c)
		}(conn)
	}
}

func (p *LocalProxy) handleConn(client net.Conn) {
	defer client.Close()

	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS5(client, br)
		return
	}
	p.handleHTTP(client, br)
}

func (p *LocalProxy) handleSOCKS5(client net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods <= 0 {
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	noAuthSupported := false
	for _, m := range methods {
		if m == 0x00 {
			noAuthSupported = true
			break
		}
	}
	if !noAuthSupported {
		_, _ = client.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return
		}
		host = netip.AddrFrom4(ip4).String()
	case 0x03:
		var lenByte [1]byte
		if _, err := io.ReadFull(br, lenByte[:]); err != nil {
			return
		}
		domain := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(br, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04:
		var ip16 [16]byte
		if _, err := io.ReadFull(br, ip16[:]); err != nil {
			return
		}
		host = netip.AddrFrom16(ip16).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	remote, err := p.dialTarget(host, targetAddr)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayBidirectional(client, br, remote)
}

func (p *LocalProxy) handleHTTP(client net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	if req.Method == http.MethodConnect {
		targetAddr := req.Host
		if targetAddr == "" {
			targetAddr = req.URL.Host
		}
		if _, _, splitErr := net.SplitHostPort(targetAddr); splitErr != nil {
			targetAddr = net.JoinHostPort(targetAddr, "443")
		}
		host, _, _ := net.SplitHostPort(targetAddr)

		remote, dialErr := p.dialTarget(host, targetAddr)
		if dialErr != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer remote.Close()

		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayBidirectional(client, br, remote)
		return
	}

	if !req.URL.IsAbs() {
		if req.Host == "" {
			_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		req.URL.Scheme = "http"
		req.URL.Host = req.Host
	}
	targetHost := req.URL.Hostname()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, _, err := net.SplitHostPort(addr)
			if err != nil {
				h = targetHost
			}
			return p.dialTargetWithCtx(ctx, network, h, addr)
		},
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(req)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(client)
}

func (p *LocalProxy) dialTarget(host, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), localProxyDialTimeout)
	defer cancel()
	return p.dialTargetWithCtx(ctx, "tcp", host, addr)
}

func (p *LocalProxy) dialTargetWithCtx(ctx context.Context, network, host, addr string) (net.Conn, error) {
	p.mu.RLock()
	cfg := p.cfg
	p.mu.RUnlock()

	target := p.selectTarget(cfg, host)
	dialFn := cfg.TunnelDial
	if target == RouteTargetDirect {
		dialFn = cfg.DirectDial
	}
	if dialFn != nil {
		return dialFn(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (p *LocalProxy) selectTarget(cfg LocalProxyConfig, host string) RouteTarget {
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "direct":
		return RouteTargetDirect
	case "tunnel":
		return RouteTargetTunnel
	default:
		cleanHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
		ip, err := netip.ParseAddr(cleanHost)
		if err != nil {
			ip = netip.Addr{}
		}
		return classifyTarget(cleanHost, ip, cfg.CustomMode, cfg.Matcher, cfg.CustomCIDRs)
	}
}

func relayBidirectional(client net.Conn, clientReader *bufio.Reader, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, clientReader)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, remote)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
}
