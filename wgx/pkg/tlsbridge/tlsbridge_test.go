package tlsbridge

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
)

func TestTLSBridgeEndToEndWithSPKIPinningAndDecoyRejection(t *testing.T) {
	// 1. Mock WireGuard UDP backend on 127.0.0.1:0.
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
			reply[4] ^= 0x3C
			_, _ = wgBackend.WriteToUDP(reply, src)
		}
	}()

	// 2. Keys + Self-Signed TLS manager with SPKI pin.
	srvPriv, _ := proto.GeneratePrivateKey()
	srvPub, _ := srvPriv.PublicKey()
	cliPriv, _ := proto.GeneratePrivateKey()
	cliPub, _ := cliPriv.PublicKey()
	psk, _ := proto.GeneratePresharedKey()

	tlsMgr, err := tlsmanager.NewManager(tlsmanager.Config{
		Mode:            tlsmanager.ModeSelfSigned,
		DataDir:         filepath.Join(t.TempDir(), "tls"),
		SelfSignedHosts: []string{"127.0.0.1", "localhost"},
	})
	if err != nil {
		t.Fatalf("tlsmanager.NewManager: %v", err)
	}

	srvBridge := NewServerBridge(func() (*net.UDPAddr, error) {
		return wgBackend.LocalAddr().(*net.UDPAddr), nil
	}, nil)
	defer srvBridge.Close()

	// 3. HTTPS server mimicking RendezvousService (decoy HTML on unauthenticated upgrade, 101 on valid HMAC).
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			pub := r.Header.Get("X-Wgx-Pub")
			tsStr := r.Header.Get("X-Wgx-Ts")
			nonce := r.Header.Get("X-Wgx-Nonce")
			tok := r.Header.Get("X-Wgx-Token")
			if ts, pErr := strconv.ParseInt(tsStr, 10, 64); pErr == nil && pub == cliPub.Base64() {
				secret, dErr := proto.DeriveSharedSecret(srvPriv, cliPub, psk)
				if dErr == nil && proto.VerifyToken(secret, pub, ts, nonce, tok) {
					srvBridge.ServeAuthenticatedUpgrade(w, r, "test-client")
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(proto.RenderPage("", 0, 0, 0)))
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen HTTPS: %v", err)
	}
	httpSrv := &http.Server{
		Handler:   mux,
		TLSConfig: tlsMgr.TLSConfig(),
	}
	go func() { _ = httpSrv.ServeTLS(ln, "", "") }()
	defer httpSrv.Close()

	rvURL := "https://" + ln.Addr().String() + "/"

	// 4. Unauthenticated WebSocket upgrade MUST receive 200 OK decoy page (zero oracle).
	{
		rawTCP, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial unauth: %v", err)
		}
		tlsCfg := tlsmanager.ClientTLSConfig("127.0.0.1", tlsMgr.ActivePins())
		tlsCfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(rawTCP, tlsCfg)
		if err := tc.Handshake(); err != nil {
			t.Fatalf("unauth TLS handshake: %v", err)
		}
		req := "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
		_, _ = tc.Write([]byte(req))
		buf := make([]byte, 512)
		n, _ := tc.Read(buf)
		_ = tc.Close()
		if !strings.Contains(string(buf[:n]), "200 OK") {
			t.Fatalf("unauthenticated upgrade did not return 200 OK decoy: %q", string(buf[:n]))
		}
	}

	// 5. Authenticated ClientBridge establishes :443 TLS tunnel and relays WireGuard packets!
	cliBridge, err := NewClientBridge(ClientConfig{
		RendezvousURL: rvURL,
		ServerIP:      netip.MustParseAddr("127.0.0.1"),
		SNI:           "127.0.0.1",
		Pins:          tlsMgr.ActivePins(),
		ClientPriv:    cliPriv,
		ServerPub:     srvPub,
		PSK:           psk,
	})
	if err != nil {
		t.Fatalf("NewClientBridge: %v", err)
	}
	defer cliBridge.Close()

	if !cliBridge.WaitConnected(context.Background(), 3*time.Second) {
		t.Fatal("ClientBridge failed to establish :443 TLS tunnel within 3s")
	}
	if srvBridge.ActiveCount() != 1 {
		t.Fatalf("srvBridge.ActiveCount = %d, want 1", srvBridge.ActiveCount())
	}

	clientWG, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(cliBridge.LocalAddrPort()))
	if err != nil {
		t.Fatalf("dial ClientBridge local UDP: %v", err)
	}
	defer clientWG.Close()

	pkt := make([]byte, 148)
	pkt[0] = 1
	pkt[4] = 0xAA
	if _, err := clientWG.Write(pkt); err != nil {
		t.Fatalf("clientWG.Write: %v", err)
	}
	_ = clientWG.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 2048)
	n, err := clientWG.Read(resp)
	if err != nil || n != len(pkt) || resp[4] != (0xAA^0x3C) {
		t.Fatalf("TLS-443 round-trip failed: n=%d err=%v byte4=0x%x", n, err, resp[4])
	}
}
