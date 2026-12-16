package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wgx/pkg/tlsmanager"
)

const (
	stateFileName = "state.json"
	tlsDirName    = "tls"
)

// RuntimeOptions configures how wgx-server starts and binds network resources.
type RuntimeOptions struct {
	DataDir                  string
	NoTunnel                 bool
	EndpointOverride         string
	RendezvousListenOverride string
	WebListenOverride        string
	PortChecker              PortChecker
	UpstreamTiming           UpstreamRendezvousTiming
}

// Runtime owns the full wgx-server lifecycle: state store, TLS manager, WireGuard tunnel
// (Direct WireGuardNT or L3 Chained Dual-WGX), NetNat manager, HTTPS rendezvous server,
// and local Web management UI.
type Runtime struct {
	opts      RuntimeOptions
	logs      *LogBuffer
	store     *StateStore
	tlsMgr    *tlsmanager.Manager
	tunnel    *SwitchableTunnelBackend
	netNat    NetNatManager
	rv        *RendezvousService
	web       *WebServer

	tunnelOpMu sync.Mutex
	tunnelErr  string

	netMu           sync.Mutex
	boundRVAddr     string
	boundHTTP01Addr string
	rvLn            net.Listener
	rvSrv           *http.Server
	http01Ln        net.Listener
	http01Srv       *http.Server
	webLn           net.Listener
	webSrv          *http.Server
	wg              sync.WaitGroup
	stopped         bool
}

// NewRuntime initializes state, TLS certificates, tunnel backend (or mock backend), and HTTP handlers.
// Call Start to bind listeners and serve traffic.
func NewRuntime(opts RuntimeOptions) (*Runtime, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("DataDir is required")
	}
	logs := NewLogBuffer(500, true)

	statePath := filepath.Join(opts.DataDir, stateFileName)
	store, created, err := OpenStateStore(statePath)
	if err != nil {
		return nil, err
	}
	if created {
		logs.Info("runtime", "initialized new server state at %s", statePath)
	}

	if ep := strings.TrimSpace(opts.EndpointOverride); ep != "" {
		_, err := store.Update(func(st *ServerState) error {
			st.PublicEndpoint = ep
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("apply endpoint override: %w", err)
		}
	}

	st := store.Snapshot()
	tlsCfg := tlsmanager.Config{
		Mode:            st.TLS.Mode,
		DataDir:         filepath.Join(opts.DataDir, tlsDirName),
		SelfSignedHosts: st.TLS.SelfSignedHosts,
		ACMEDomain:      st.TLS.ACMEDomain,
		ACMEEmail:       st.TLS.ACMEEmail,
	}
	tlsMgr, err := tlsmanager.NewManager(tlsCfg)
	if err != nil {
		if st.TLS.Mode != tlsmanager.ModeSelfSigned {
			logs.Warn("tls", "failed to initialize %s mode (%v); falling back to self_signed so 443 stays online", st.TLS.Mode, err)
			tlsCfg.Mode = tlsmanager.ModeSelfSigned
			tlsMgr, err = tlsmanager.NewManager(tlsCfg)
			if err == nil {
				_, _ = store.Update(func(cur *ServerState) error {
					cur.TLS.Mode = tlsmanager.ModeSelfSigned
					return nil
				})
			}
		}
		if err != nil {
			return nil, fmt.Errorf("initialize TLS manager: %w", err)
		}
	}

	rt := &Runtime{
		opts:   opts,
		logs:   logs,
		store:  store,
		tlsMgr: tlsMgr,
		tunnel: NewSwitchableTunnelBackend(nil),
	}

	if opts.NoTunnel {
		rt.netNat = &NoopNetNatManager{}
	} else {
		rt.netNat = newPlatformNetNatManager(logs)
	}

	if err := rt.ReconfigureTunnel(); err != nil {
		return nil, err
	}

	if !opts.NoTunnel {
		rvTarget := st.RendezvousListenAddr
		if strings.TrimSpace(opts.RendezvousListenOverride) != "" {
			rvTarget = strings.TrimSpace(opts.RendezvousListenOverride)
		}
		syncFirewallIfSupported(st.PortPoolStart, st.PortPoolEnd, rvTarget, logs)
	}

	rv := NewRendezvousService(store, rt.tunnel, logs)
	if opts.PortChecker != nil {
		rv.portChecker = opts.PortChecker
	}
	rt.rv = rv

	rt.web = NewWebServer(store, tlsMgr, rt.tunnel, rv, rt.netNat, logs, WebHooks{
		OnRendezvousRebind: rt.RebindRendezvous,
		OnFirewallSync: func(portStart, portEnd uint16, rvListenAddr string) {
			if !rt.opts.NoTunnel {
				syncFirewallIfSupported(portStart, portEnd, rvListenAddr, rt.logs)
			}
		},
		GetTunnelError: func() string { return rt.getTunnelError() },
		IsNoTunnel:     func() bool { return rt.opts.NoTunnel },
		EffectiveRVAddr: func() string {
			return rt.RendezvousAddr()
		},
		GetServerMode: func() string {
			return rt.ServerMode()
		},
		GetUpstreamStatus: func() UpstreamStatusSnapshot {
			return rt.UpstreamStatus()
		},
		OnUpstreamReconfigure: func() error {
			return rt.ReconfigureTunnel()
		},
		OnUpstreamSettingsUpdated: func(mtu uint32, allowP2P bool) error {
			return rt.ApplyUpstreamNATConfig(mtu, allowP2P)
		},
		OnUpstreamSync: func(ctx context.Context) (UpstreamLookupResult, error) {
			return rt.SyncUpstream(ctx)
		},
	})

	return rt, nil
}

func (rt *Runtime) getTunnelError() string {
	rt.tunnelOpMu.Lock()
	defer rt.tunnelOpMu.Unlock()
	return rt.tunnelErr
}

// ServerMode returns "chained" when L3 dual-WGX second-hop mode is enabled, or "direct" otherwise.
func (rt *Runtime) ServerMode() string {
	st := rt.store.Snapshot()
	if st.Upstream.Enabled && st.Upstream.Profile != nil {
		return "chained"
	}
	return "direct"
}

// ReconfigureTunnel closes the previous data-plane backend (if any) and opens the backend
// matching the persisted ServerState (Chained Dual-WGX when upstream.enabled is true,
// Direct WireGuardNT + NetNat otherwise, or MemoryTunnelBackend in --no-tunnel mode).
func (rt *Runtime) ReconfigureTunnel() error {
	rt.tunnelOpMu.Lock()
	defer rt.tunnelOpMu.Unlock()

	st := rt.store.Snapshot()
	devCfg, err := rt.store.BuildDeviceConfig()
	if err != nil {
		return err
	}

	if rt.opts.NoTunnel {
		if cur, ok := rt.tunnel.Current().(*MemoryTunnelBackend); ok && cur != nil {
			rt.tunnelErr = ""
			return cur.ApplyConfig(devCfg)
		}
		memBackend, mErr := NewMemoryTunnelBackend(devCfg)
		if mErr != nil {
			return mErr
		}
		if prev := rt.tunnel.Replace(memBackend); prev != nil {
			_ = prev.Close()
		}
		rt.tunnelErr = ""
		rt.logs.Info("runtime", "running with in-memory tunnel backend (--no-tunnel)")
		return nil
	}

	// Release current UDP socket / adapter cleanly before opening replacement backend.
	if prev := rt.tunnel.Replace(nil); prev != nil {
		_ = prev.Close()
	}

	srvAddr, addrErr := rt.store.ServerAddressPrefix()
	if addrErr != nil {
		return addrErr
	}

	if st.Upstream.Enabled && st.Upstream.Profile != nil {
		chained, cErr := NewChainedTunnelBackend(ChainedOptions{
			DownstreamSubnet:    srvAddr.Masked(),
			DownstreamGatewayIP: srvAddr.Addr(),
			DownstreamMTU:       st.MTU,
			DownstreamConfig:    devCfg,
			Upstream:            st.Upstream,
			UpstreamTiming:      rt.opts.UpstreamTiming,
			OnUpstreamPortChanged: func(port uint16, epoch int64) {
				_ = rt.store.UpdateUpstreamEndpointState(port, epoch)
			},
			Logs: rt.logs,
		})
		if cErr != nil {
			rt.tunnelErr = cErr.Error()
			rt.logs.Error("chain", "failed to initialize L3 dual-WGX chained backend: %v", cErr)
			memFallback, _ := NewMemoryTunnelBackend(devCfg)
			rt.tunnel.Replace(memFallback)
			return cErr
		}
		rt.tunnelErr = ""
		rt.tunnel.Replace(chained)
		return nil
	}

	winBackend, wErr := openWindowsTunnelOrFallback(st, srvAddr, devCfg, rt.logs)
	if wErr != nil {
		// Keep rendezvous + Web UI alive so operator can diagnose the driver error via UI.
		rt.tunnelErr = wErr.Error()
		rt.logs.Error("tunnel", "WireGuardNT initialization failed: %v", wErr)
		memFallback, _ := NewMemoryTunnelBackend(devCfg)
		rt.tunnel.Replace(memFallback)
	} else {
		rt.tunnelErr = ""
		rt.tunnel.Replace(winBackend)
	}
	nnStatus := rt.netNat.Ensure(st.NetNatName, st.Subnet)
	rt.logs.Info("netnat", "status: %s", nnStatus.Message)
	return nil
}

// ApplyUpstreamNATConfig hot-updates the active chained router's MTU and peer-to-peer settings.
func (rt *Runtime) ApplyUpstreamNATConfig(mtu uint32, allowP2P bool) error {
	if chained, ok := rt.tunnel.Current().(*ChainedTunnelBackend); ok && chained != nil {
		return chained.UpdateNATConfig(mtu, allowP2P)
	}
	return nil
}

// SyncUpstream triggers an immediate read-only rendezvous lookup and handshake pulse against Hop 2.
func (rt *Runtime) SyncUpstream(ctx context.Context) (UpstreamLookupResult, error) {
	chained, ok := rt.tunnel.Current().(*ChainedTunnelBackend)
	if !ok || chained == nil {
		return UpstreamLookupResult{}, errors.New("二跳级联模式当前未运行")
	}
	return chained.SyncUpstream(ctx)
}

// UpstreamStatus returns the live redacted status of Hop 2 upstream chaining.
func (rt *Runtime) UpstreamStatus() UpstreamStatusSnapshot {
	st := rt.store.Snapshot()
	if chained, ok := rt.tunnel.Current().(*ChainedTunnelBackend); ok && chained != nil {
		return chained.UpstreamStatus(st.Upstream)
	}
	return BuildStaticUpstreamStatus(st.Upstream, rt.opts.NoTunnel)
}

// Start binds the HTTPS rendezvous listener, optional HTTP-01 challenge listener, and local Web UI listener.
func (rt *Runtime) Start(ctx context.Context) error {
	st := rt.store.Snapshot()

	rvAddr := st.RendezvousListenAddr
	if s := strings.TrimSpace(rt.opts.RendezvousListenOverride); s != "" {
		rvAddr = s
	}
	webAddr := st.WebListenAddr
	if s := strings.TrimSpace(rt.opts.WebListenOverride); s != "" {
		webAddr = s
	}

	if err := rt.RebindRendezvous(rvAddr, st.HTTPChallengeAddr); err != nil {
		return err
	}

	webLn, err := net.Listen("tcp", webAddr)
	if err != nil {
		_ = rt.Stop(context.Background())
		return fmt.Errorf("listen Web UI %s: %w", webAddr, err)
	}
	webSrv := &http.Server{
		Handler:           rt.web.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	rt.netMu.Lock()
	rt.webLn = webLn
	rt.webSrv = webSrv
	rt.netMu.Unlock()

	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		if err := webSrv.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			rt.logs.Error("web", "Web UI server exited: %v", err)
		}
	}()

	rt.logs.Info("runtime", "Web UI listening at http://%s", webLn.Addr().String())

	if ctx != nil && ctx.Done() != nil {
		go func() {
			<-ctx.Done()
			_ = rt.Stop(context.Background())
		}()
	}
	return nil
}

// RebindRendezvous updates the HTTPS rendezvous and optional HTTP-01 challenge listeners cleanly.
// Unchanged listener addresses are kept active without interruption.
func (rt *Runtime) RebindRendezvous(rvAddr, http01Addr string) error {
	rt.netMu.Lock()
	defer rt.netMu.Unlock()

	if rt.stopped {
		return errors.New("runtime is stopped")
	}

	rvAddr = strings.TrimSpace(rvAddr)
	http01Addr = strings.TrimSpace(http01Addr)

	rvSameActual := rt.rvLn != nil && rt.rvLn.Addr().String() == rvAddr
	needRVRebind := rt.rvSrv == nil || (rvAddr != rt.boundRVAddr && !rvSameActual)

	h01SameActual := rt.http01Ln != nil && rt.http01Ln.Addr().String() == http01Addr
	needH01Rebind := false
	if http01Addr == "" {
		needH01Rebind = rt.http01Srv != nil
	} else {
		needH01Rebind = rt.http01Srv == nil || (http01Addr != rt.boundHTTP01Addr && !h01SameActual)
	}

	var (
		newRVLn  net.Listener
		newRVSrv *http.Server
	)
	if needRVRebind {
		rawRVLn, err := net.Listen("tcp", rvAddr)
		if err != nil {
			return fmt.Errorf("listen HTTPS rendezvous %s: %w", rvAddr, err)
		}
		newRVLn = rawRVLn
		newRVSrv = &http.Server{
			Handler:           rt.rv,
			TLSConfig:         rt.tlsMgr.TLSConfig(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	var (
		newHTTP01Ln  net.Listener
		newHTTP01Srv *http.Server
	)
	if needH01Rebind && http01Addr != "" {
		var err error
		newHTTP01Ln, err = net.Listen("tcp", http01Addr)
		if err != nil {
			if newRVLn != nil {
				_ = newRVLn.Close()
			}
			return fmt.Errorf("listen HTTP-01 challenge %s: %w", http01Addr, err)
		}
		newHTTP01Srv = &http.Server{
			Handler:           rt.tlsMgr.HTTPChallengeHandler(http.NotFoundHandler()),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	if needRVRebind {
		oldRVSrv := rt.rvSrv
		oldRVLn := rt.rvLn
		rt.rvLn = newRVLn
		rt.rvSrv = newRVSrv
		rt.boundRVAddr = rvAddr

		rt.wg.Add(1)
		go func(srv *http.Server, ln net.Listener) {
			defer rt.wg.Done()
			if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				rt.logs.Error("rendezvous", "HTTPS server exited: %v", err)
			}
		}(newRVSrv, newRVLn)
		rt.logs.Info("rendezvous", "HTTPS rendezvous listening on %s (mode=%s)", newRVLn.Addr().String(), rt.tlsMgr.Info().Mode)
		closeServerQuiet(oldRVSrv, oldRVLn)
	} else {
		rt.boundRVAddr = rvAddr
	}

	if needH01Rebind {
		oldHTTP01Srv := rt.http01Srv
		oldHTTP01Ln := rt.http01Ln
		rt.http01Ln = newHTTP01Ln
		rt.http01Srv = newHTTP01Srv
		rt.boundHTTP01Addr = http01Addr

		if newHTTP01Srv != nil {
			rt.wg.Add(1)
			go func(srv *http.Server, ln net.Listener) {
				defer rt.wg.Done()
				if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					rt.logs.Error("acme", "HTTP-01 listener exited: %v", err)
				}
			}(newHTTP01Srv, newHTTP01Ln)
			rt.logs.Info("acme", "HTTP-01 challenge listener active on %s", newHTTP01Ln.Addr().String())
		} else {
			rt.logs.Info("acme", "HTTP-01 challenge listener disabled")
		}
		closeServerQuiet(oldHTTP01Srv, oldHTTP01Ln)
	} else {
		rt.boundHTTP01Addr = http01Addr
	}

	return nil
}

// Stop gracefully shuts down all HTTP servers and closes the tunnel backend.
func (rt *Runtime) Stop(ctx context.Context) error {
	rt.netMu.Lock()
	if rt.stopped {
		rt.netMu.Unlock()
		return nil
	}
	rt.stopped = true
	webSrv, webLn := rt.webSrv, rt.webLn
	rvSrv, rvLn := rt.rvSrv, rt.rvLn
	h01Srv, h01Ln := rt.http01Srv, rt.http01Ln
	rt.webSrv, rt.webLn = nil, nil
	rt.rvSrv, rt.rvLn = nil, nil
	rt.http01Srv, rt.http01Ln = nil, nil
	rt.netMu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}

	if webSrv != nil {
		_ = webSrv.Shutdown(ctx)
	} else if webLn != nil {
		_ = webLn.Close()
	}
	if rvSrv != nil {
		_ = rvSrv.Shutdown(ctx)
	} else if rvLn != nil {
		_ = rvLn.Close()
	}
	if h01Srv != nil {
		_ = h01Srv.Shutdown(ctx)
	} else if h01Ln != nil {
		_ = h01Ln.Close()
	}

	rt.wg.Wait()
	if rt.tunnel != nil {
		_ = rt.tunnel.Close()
	}
	return nil
}

func closeServerQuiet(srv *http.Server, ln net.Listener) {
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
}

// Store returns the server StateStore.
func (rt *Runtime) Store() *StateStore { return rt.store }

// TLSManager returns the TLS certificate manager.
func (rt *Runtime) TLSManager() *tlsmanager.Manager { return rt.tlsMgr }

// Tunnel returns the active TunnelBackend (Windows WireGuardNT or MemoryTunnelBackend).
func (rt *Runtime) Tunnel() TunnelBackend { return rt.tunnel }

// Rendezvous returns the RendezvousService.
func (rt *Runtime) Rendezvous() *RendezvousService { return rt.rv }

// Logs returns the audit log buffer.
func (rt *Runtime) Logs() *LogBuffer { return rt.logs }

// WebURL returns the bound HTTP base URL for the local management UI.
func (rt *Runtime) WebURL() string {
	rt.netMu.Lock()
	defer rt.netMu.Unlock()
	if rt.webLn == nil {
		return ""
	}
	return "http://" + rt.webLn.Addr().String()
}

// RendezvousAddr returns the currently bound host:port of the HTTPS rendezvous server.
func (rt *Runtime) RendezvousAddr() string {
	rt.netMu.Lock()
	defer rt.netMu.Unlock()
	if rt.rvLn == nil {
		return ""
	}
	return rt.rvLn.Addr().String()
}

// HTTP01Addr returns the currently bound host:port of the HTTP-01 challenge listener, or empty if disabled.
func (rt *Runtime) HTTP01Addr() string {
	rt.netMu.Lock()
	defer rt.netMu.Unlock()
	if rt.http01Ln == nil {
		return ""
	}
	return rt.http01Ln.Addr().String()
}

// AdminToken returns the current Web UI administrator token.
func (rt *Runtime) AdminToken() string {
	return rt.store.Snapshot().AdminToken
}
