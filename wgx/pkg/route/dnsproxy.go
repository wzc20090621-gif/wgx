package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsUpstreamTimeout = 3 * time.Second
	dnsMaxPacketBytes  = 4096
	minDynamicTTL      = 60 * time.Second
	maxDynamicTTL      = 3600 * time.Second
)

// DNSProxyConfig configures the lightweight local UDP split-tunnel DNS resolver.
type DNSProxyConfig struct {
	ListenAddr     string
	DirectUpstream string
	TunnelUpstream string
	CustomMode     CustomMode
	Matcher        *DomainMatcher
	DirectDial     func(ctx context.Context, network, addr string) (net.Conn, error)
	TunnelDial     func(ctx context.Context, network, addr string) (net.Conn, error)
	OnResolved     func(domain string, target RouteTarget, ips []netip.Addr, ttl time.Duration)
	OnLog          func(level, msg string)
}

// DNSProxy forwards UDP DNS queries to DirectUpstream or TunnelUpstream according to
// domain rules and notifies OnResolved with returned IPv4 A records for dynamic routing.
type DNSProxy struct {
	mu  sync.RWMutex
	cfg DNSProxyConfig

	pc     net.PacketConn
	wg     sync.WaitGroup
	stopCh chan struct{}
}

// NewDNSProxy constructs a DNSProxy with cfg defaults filled.
func NewDNSProxy(cfg DNSProxyConfig) *DNSProxy {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.53:53"
	}
	if strings.TrimSpace(cfg.DirectUpstream) == "" {
		cfg.DirectUpstream = "223.5.5.5:53"
	}
	if strings.TrimSpace(cfg.TunnelUpstream) == "" {
		cfg.TunnelUpstream = "1.1.1.1:53"
	}
	if cfg.CustomMode == "" {
		cfg.CustomMode = CustomModeBypass
	}
	return &DNSProxy{cfg: cfg}
}

// Start binds the local UDP socket and begins serving DNS queries.
func (p *DNSProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pc != nil {
		return errors.New("dns proxy already started")
	}
	pc, err := net.ListenPacket("udp", p.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen DNS proxy %s: %w", p.cfg.ListenAddr, err)
	}
	p.pc = pc
	p.stopCh = make(chan struct{})
	p.wg.Add(1)
	go p.serveLoop(pc, p.stopCh)
	return nil
}

// Stop closes the UDP socket and waits for the serving loop to exit.
func (p *DNSProxy) Stop() error {
	p.mu.Lock()
	pc := p.pc
	stopCh := p.stopCh
	p.pc = nil
	p.stopCh = nil
	p.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if pc != nil {
		_ = pc.Close()
	}
	p.wg.Wait()
	return nil
}

// Addr returns the bound UDP listen address, or empty string if not running.
func (p *DNSProxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.pc == nil {
		return ""
	}
	return p.pc.LocalAddr().String()
}

// UpdateRules hot-updates domain matching and upstream DNS servers without restarting the listener.
func (p *DNSProxy) UpdateRules(mode CustomMode, matcher *DomainMatcher, directUp, tunnelUp string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if mode != "" {
		p.cfg.CustomMode = mode
	}
	p.cfg.Matcher = matcher
	if strings.TrimSpace(directUp) != "" {
		p.cfg.DirectUpstream = normalizeDNSHostPort(directUp)
	}
	if strings.TrimSpace(tunnelUp) != "" {
		p.cfg.TunnelUpstream = normalizeDNSHostPort(tunnelUp)
	}
}

func (p *DNSProxy) serveLoop(pc net.PacketConn, stopCh chan struct{}) {
	defer p.wg.Done()
	buf := make([]byte, dnsMaxPacketBytes)
	for {
		n, clientAddr, err := pc.ReadFrom(buf)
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
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		p.wg.Add(1)
		go func(query []byte, addr net.Addr) {
			defer p.wg.Done()
			p.handleQuery(pc, query, addr)
		}(pkt, clientAddr)
	}
}

func (p *DNSProxy) handleQuery(pc net.PacketConn, query []byte, clientAddr net.Addr) {
	domain, qID, ok := extractQueryDomain(query)
	if !ok {
		return
	}

	p.mu.RLock()
	cfg := p.cfg
	p.mu.RUnlock()

	target := classifyTarget(domain, netip.Addr{}, cfg.CustomMode, cfg.Matcher, nil)
	upstream := cfg.TunnelUpstream
	dialFn := cfg.TunnelDial
	if target == RouteTargetDirect {
		upstream = cfg.DirectUpstream
		dialFn = cfg.DirectDial
	}
	upstream = normalizeDNSHostPort(upstream)

	resp, err := forwardUDPDNS(query, upstream, dialFn)
	if err != nil {
		if cfg.OnLog != nil {
			cfg.OnLog("WARN", fmt.Sprintf("DNS query %q via %s (%s) failed: %v", domain, target, upstream, err))
		}
		if failResp := buildServFail(qID); len(failResp) > 0 {
			_, _ = pc.WriteTo(failResp, clientAddr)
		}
		return
	}

	_, _ = pc.WriteTo(resp, clientAddr)

	if cfg.OnResolved != nil {
		if ips, ttl := extractARecords(resp); len(ips) > 0 {
			cfg.OnResolved(domain, target, ips, ttl)
		}
	}
}

func classifyTarget(host string, ip netip.Addr, customMode CustomMode, matcher *DomainMatcher, cidrs []netip.Prefix) RouteTarget {
	matched := false
	if matcher != nil && host != "" {
		matched = matcher.Match(host)
	}
	if !matched && ip.IsValid() && ContainsAddr(cidrs, ip.Unmap()) {
		matched = true
	}

	if customMode == CustomModeOnly {
		if matched {
			return RouteTargetTunnel
		}
		return RouteTargetDirect
	}

	// CustomModeBypass (default): matched rules bypass tunnel, unmatched use tunnel.
	if matched {
		return RouteTargetDirect
	}
	return RouteTargetTunnel
}

func extractQueryDomain(pkt []byte) (string, uint16, bool) {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(pkt)
	if err != nil {
		return "", 0, false
	}
	q, err := parser.Question()
	if err != nil {
		return "", hdr.ID, false
	}
	return strings.TrimSuffix(strings.ToLower(q.Name.String()), "."), hdr.ID, true
}

func extractARecords(resp []byte) ([]netip.Addr, time.Duration) {
	var parser dnsmessage.Parser
	if _, err := parser.Start(resp); err != nil {
		return nil, 0
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, 0
	}

	var (
		ips    []netip.Addr
		minTTL uint32
		hasTTL bool
	)
	for {
		hdr, err := parser.AnswerHeader()
		if err != nil {
			break
		}
		if hdr.Type == dnsmessage.TypeA && hdr.Class == dnsmessage.ClassINET {
			a, aErr := parser.AResource()
			if aErr == nil {
				ips = append(ips, netip.AddrFrom4(a.A))
				if !hasTTL || hdr.TTL < minTTL {
					minTTL = hdr.TTL
					hasTTL = true
				}
			}
		} else {
			if sErr := parser.SkipAnswer(); sErr != nil {
				break
			}
		}
	}
	if len(ips) == 0 {
		return nil, 0
	}

	ttl := time.Duration(minTTL) * time.Second
	if !hasTTL || ttl < minDynamicTTL {
		ttl = minDynamicTTL
	}
	if ttl > maxDynamicTTL {
		ttl = maxDynamicTTL
	}
	return ips, ttl
}

func forwardUDPDNS(query []byte, upstream string, dialFn func(context.Context, string, string) (net.Conn, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsUpstreamTimeout)
	defer cancel()

	var (
		conn net.Conn
		err  error
	)
	if dialFn != nil {
		conn, err = dialFn(ctx, "udp", upstream)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "udp", upstream)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(dnsUpstreamTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, dnsMaxPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func buildServFail(id uint16) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 id,
		Response:           true,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeServerFailure,
	})
	raw, err := b.Finish()
	if err != nil {
		return nil
	}
	return raw
}

func normalizeDNSHostPort(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "1.1.1.1:53"
	}
	if _, _, err := net.SplitHostPort(trimmed); err == nil {
		return trimmed
	}
	return net.JoinHostPort(trimmed, "53")
}
