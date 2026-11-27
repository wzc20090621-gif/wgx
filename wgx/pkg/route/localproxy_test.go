package route

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

func startEchoServer(t *testing.T, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, tag+":")
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestLocalProxySOCKS5AndHTTPConnect(t *testing.T) {
	directEcho := startEchoServer(t, "DIRECT")
	tunnelEcho := startEchoServer(t, "TUNNEL")

	matcher, err := NewDomainMatcher([]string{"*.cn", "internal.test"})
	if err != nil {
		t.Fatalf("NewDomainMatcher: %v", err)
	}

	var (
		mu      sync.Mutex
		choices []RouteTarget
	)
	recordChoice := func(tgt RouteTarget, actualAddr string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			choices = append(choices, tgt)
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, actualAddr)
		}
	}

	proxy := NewLocalProxy(LocalProxyConfig{
		ListenAddr:  "127.0.0.1:0",
		Mode:        "auto",
		CustomMode:  CustomModeBypass,
		Matcher:     matcher,
		CustomCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		DirectDial:  recordChoice(RouteTargetDirect, directEcho),
		TunnelDial:  recordChoice(RouteTargetTunnel, tunnelEcho),
	})
	if err := proxy.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = proxy.Stop() }()

	// 1. SOCKS5 CONNECT with Domain matching *.cn -> DirectDial.
	{
		c, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var authResp [2]byte
		if _, err := io.ReadFull(c, authResp[:]); err != nil || authResp != [2]byte{0x05, 0x00} {
			t.Fatalf("SOCKS5 auth failed: %v %v", authResp, err)
		}

		host := "news.baidu.cn"
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		req = binary.BigEndian.AppendUint16(req, 443)
		_, _ = c.Write(req)

		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("SOCKS5 connect reply failed: %v %v", rep, err)
		}

		_, _ = io.WriteString(c, "hello")
		_ = c.(*net.TCPConn).CloseWrite()
		out, _ := io.ReadAll(c)
		_ = c.Close()
		if string(out) != "DIRECT:hello" {
			t.Fatalf("SOCKS5 domain relay = %q, want DIRECT:hello", string(out))
		}
	}

	// 2. SOCKS5 CONNECT with IPv4 outside custom CIDR -> TunnelDial.
	{
		c, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var authResp [2]byte
		_, _ = io.ReadFull(c, authResp[:])

		req := []byte{0x05, 0x01, 0x00, 0x01, 198, 51, 100, 5}
		req = binary.BigEndian.AppendUint16(req, 8080)
		_, _ = c.Write(req)

		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("SOCKS5 IPv4 connect reply failed: %v %v", rep, err)
		}
		_, _ = io.WriteString(c, "ping")
		_ = c.(*net.TCPConn).CloseWrite()
		out, _ := io.ReadAll(c)
		_ = c.Close()
		if string(out) != "TUNNEL:ping" {
			t.Fatalf("SOCKS5 IPv4 relay = %q, want TUNNEL:ping", string(out))
		}
	}

	// 3. HTTP CONNECT -> unmatched domain -> TunnelDial.
	{
		c, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_, _ = io.WriteString(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTP CONNECT failed: resp=%v err=%v", resp, err)
		}
		_, _ = io.WriteString(c, "tunnel-http")
		_ = c.(*net.TCPConn).CloseWrite()
		out, _ := io.ReadAll(br)
		_ = c.Close()
		if string(out) != "TUNNEL:tunnel-http" {
			t.Fatalf("HTTP CONNECT relay = %q, want TUNNEL:tunnel-http", string(out))
		}
	}

	// 4. Plain HTTP proxy GET request via Direct target.
	{
		srvAddr := directEcho
		_ = srvAddr
		// Spin up an actual HTTP backend server to verify full HTTP request forwarding.
		httpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen http: %v", err)
		}
		defer httpLn.Close()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "PLAIN-HTTP-OK")
		})}
		go func() { _ = srv.Serve(httpLn) }()
		defer srv.Close()

		_, portStr, _ := net.SplitHostPort(httpLn.Addr().String())
		httpPort, _ := strconv.Atoi(portStr)
		directProxy := NewLocalProxy(LocalProxyConfig{
			ListenAddr: "127.0.0.1:0",
			Mode:       "direct",
			DirectDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)))
			},
		})
		if err := directProxy.Start(); err != nil {
			t.Fatalf("Start directProxy: %v", err)
		}
		defer func() { _ = directProxy.Stop() }()

		proxyURL, _ := url.Parse("http://" + directProxy.Addr())
		hc := &http.Client{
			Timeout:   3 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		}
		resp, err := hc.Get("http://anything.local/hello")
		if err != nil {
			t.Fatalf("HTTP GET via proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "PLAIN-HTTP-OK" {
			t.Fatalf("plain HTTP proxy body = %q, want PLAIN-HTTP-OK", string(body))
		}
	}
}
