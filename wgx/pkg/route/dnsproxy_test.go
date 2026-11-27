package route

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func startMockDNSServer(t *testing.T, answerIP [4]byte, ttl uint32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			var parser dnsmessage.Parser
			hdr, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}

			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionAvailable: true,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   ttl,
			}, dnsmessage.AResource{A: answerIP})
			resp, err := b.Finish()
			if err == nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func sendDNSQueryA(t *testing.T, serverAddr, domain string) (netip.Addr, error) {
	t.Helper()
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		return netip.Addr{}, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:               0x1234,
		RecursionDesired: true,
	})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	pkt, err := b.Finish()
	if err != nil {
		return netip.Addr{}, err
	}

	conn, err := net.DialTimeout("udp", serverAddr, 2*time.Second)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return netip.Addr{}, err
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return netip.Addr{}, err
	}

	ips, _ := extractARecords(buf[:n])
	if len(ips) == 0 {
		return netip.Addr{}, nil
	}
	return ips[0], nil
}

func TestDNSProxySplitModesAndOnResolved(t *testing.T) {
	directIP := netip.MustParseAddr("203.0.113.10")
	tunnelIP := netip.MustParseAddr("198.51.100.20")
	directAddr := startMockDNSServer(t, directIP.As4(), 120)
	tunnelAddr := startMockDNSServer(t, tunnelIP.As4(), 15) // below minDynamicTTL -> clamped to 60s

	matcher, err := NewDomainMatcher([]string{"*.cn", "direct.example.org"})
	if err != nil {
		t.Fatalf("NewDomainMatcher: %v", err)
	}

	type resolvedEvent struct {
		domain string
		target RouteTarget
		ip     netip.Addr
		ttl    time.Duration
	}
	var (
		mu     sync.Mutex
		events []resolvedEvent
	)
	notify := make(chan resolvedEvent, 8)

	proxy := NewDNSProxy(DNSProxyConfig{
		ListenAddr:     "127.0.0.1:0",
		DirectUpstream: directAddr,
		TunnelUpstream: tunnelAddr,
		CustomMode:     CustomModeBypass,
		Matcher:        matcher,
		OnResolved: func(domain string, target RouteTarget, ips []netip.Addr, ttl time.Duration) {
			ev := resolvedEvent{domain: domain, target: target, ip: ips[0], ttl: ttl}
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			notify <- ev
		},
	})
	if err := proxy.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxy.Stop() }()

	// Bypass mode: matched domain -> Direct; unmatched -> Tunnel.
	got, err := sendDNSQueryA(t, proxy.Addr(), "www.baidu.cn")
	if err != nil || got != directIP {
		t.Fatalf("bypass matched domain IP=%v err=%v, want %v", got, err, directIP)
	}
	ev1 := <-notify
	if ev1.target != RouteTargetDirect || ev1.ttl != 120*time.Second || ev1.ip != directIP {
		t.Fatalf("unexpected direct callback event: %+v", ev1)
	}

	got, err = sendDNSQueryA(t, proxy.Addr(), "api.openai.com")
	if err != nil || got != tunnelIP {
		t.Fatalf("bypass unmatched domain IP=%v err=%v, want %v", got, err, tunnelIP)
	}
	ev2 := <-notify
	if ev2.target != RouteTargetTunnel || ev2.ttl != minDynamicTTL || ev2.ip != tunnelIP {
		t.Fatalf("unexpected tunnel callback event (TTL clamp check): %+v", ev2)
	}

	// Switch hot to CustomModeOnly: matched domain -> Tunnel; unmatched -> Direct.
	proxy.UpdateRules(CustomModeOnly, matcher, directAddr, tunnelAddr)

	got, err = sendDNSQueryA(t, proxy.Addr(), "direct.example.org")
	if err != nil || got != tunnelIP {
		t.Fatalf("only-mode matched domain IP=%v err=%v, want %v", got, err, tunnelIP)
	}
	ev3 := <-notify
	if ev3.target != RouteTargetTunnel {
		t.Fatalf("expected RouteTargetTunnel in only-mode, got %s", ev3.target)
	}

	got, err = sendDNSQueryA(t, proxy.Addr(), "unmatched.net")
	if err != nil || got != directIP {
		t.Fatalf("only-mode unmatched domain IP=%v err=%v, want %v", got, err, directIP)
	}
	ev4 := <-notify
	if ev4.target != RouteTargetDirect {
		t.Fatalf("expected RouteTargetDirect in only-mode, got %s", ev4.target)
	}
}
