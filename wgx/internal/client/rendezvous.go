package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"wgx/pkg/proto"
	"wgx/pkg/tlsmanager"
)

const (
	defaultTickInterval         = 10 * time.Second
	defaultUnhealthyAfter       = 180 * time.Second
	defaultStartupGrace         = 20 * time.Second
	defaultRefreshGap           = 5 * time.Minute
	defaultMinReportGap         = 30 * time.Second
	defaultBaseBackoff          = 30 * time.Second
	defaultMaxBackoff           = 5 * time.Minute
	defaultDPIBlackholeWindow   = 30 * time.Second
	maxRendezvousRespBody       = 1 << 20
)

// LookupResult summarizes one rendezvous POST request outcome.
type LookupResult struct {
	Port    uint16        `json:"port"`
	Epoch   int64         `json:"epoch"`
	Retry   time.Duration `json:"retry"`
	Latency time.Duration `json:"latency"`
	Status  string        `json:"status"`
}

// RendezvousTiming overrides monitor polling intervals (primarily for deterministic unit tests).
type RendezvousTiming struct {
	TickInterval       time.Duration
	UnhealthyAfter     time.Duration
	StartupGrace       time.Duration
	RefreshGap         time.Duration
	MinReportGap       time.Duration
	BaseBackoff        time.Duration
	MaxBackoff         time.Duration
	DPIBlackholeWindow time.Duration
}

// MonitorCallbacks decouples RendezvousClient's self-healing loop from tunnel backend specifics.
type MonitorCallbacks struct {
	ActivePort      func() uint16
	HandshakeStatus func() (time.Time, bool)
	TrafficStats    func() (rxBytes, txBytes uint64)
	ConnectedAt     func() time.Time
	OnNewPort       func(port uint16, epoch int64, source string) error
	// OnDPIBlackhole is invoked when UDP appears blocked or blackholed after handshake.
	// Returning true signals the transport switched (e.g. to :443 TLS fallback) and resets backoff.
	OnDPIBlackhole  func(reason string) bool
	// IsTLS443Active reports whether traffic is currently carried over the :443 TLS tunnel,
	// in which case stale handshakes must NOT trigger server UDP port rotation (state=down).
	IsTLS443Active  func() bool
	OnEvent         func(res LookupResult, err error)
	Logf            func(level, msg string)
}

// RendezvousClient queries and reports to the server HTTPS rendezvous endpoint using SPKI Pinning
// (when configured) or standard OS CA roots.
type RendezvousClient struct {
	profile     proto.PairingPayload
	clientPriv  proto.Key
	serverPub   proto.Key
	psk         proto.Key
	sniHost     string
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	timing      RendezvousTiming
	now         func() time.Time
}

// NewRendezvousClient builds a RendezvousClient from a validated PairingPayload.
func NewRendezvousClient(
	profile proto.PairingPayload,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	timing RendezvousTiming,
) (*RendezvousClient, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	cPriv, err := proto.ParseKeyBase64(profile.ClientPrivateKey)
	if err != nil {
		return nil, err
	}
	sPub, err := proto.ParseKeyBase64(profile.ServerPublicKey)
	if err != nil {
		return nil, err
	}
	var psk proto.Key
	if strings.TrimSpace(profile.PresharedKey) != "" {
		psk, err = proto.ParseKeyBase64(profile.PresharedKey)
		if err != nil {
			return nil, err
		}
	}

	parsedURL, err := url.Parse(profile.RendezvousURL)
	if err != nil {
		return nil, err
	}
	sni := strings.TrimSpace(profile.SNI)
	if sni == "" {
		sni = parsedURL.Hostname()
	}

	if timing.TickInterval <= 0 {
		timing.TickInterval = defaultTickInterval
	}
	if timing.UnhealthyAfter <= 0 {
		timing.UnhealthyAfter = defaultUnhealthyAfter
	}
	if timing.StartupGrace <= 0 {
		timing.StartupGrace = defaultStartupGrace
	}
	if timing.RefreshGap <= 0 {
		timing.RefreshGap = defaultRefreshGap
	}
	if timing.MinReportGap <= 0 {
		timing.MinReportGap = defaultMinReportGap
	}
	if timing.BaseBackoff <= 0 {
		timing.BaseBackoff = defaultBaseBackoff
	}
	if timing.MaxBackoff <= 0 {
		timing.MaxBackoff = defaultMaxBackoff
	}
	if timing.DPIBlackholeWindow <= 0 {
		timing.DPIBlackholeWindow = defaultDPIBlackholeWindow
	}

	return &RendezvousClient{
		profile:     profile,
		clientPriv:  cPriv,
		serverPub:   sPub,
		psk:         psk,
		sniHost:     sni,
		dialContext: dialContext,
		timing:      timing,
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

// Lookup performs a read-only rendezvous POST query (state="") to align with the server's active UDP port.
func (c *RendezvousClient) Lookup(ctx context.Context, timeout time.Duration) (LookupResult, error) {
	return c.postState(ctx, "", timeout)
}

// ReportDown reports state=down to ask the server to rotate its UDP port if no healthy peers are active.
func (c *RendezvousClient) ReportDown(ctx context.Context, timeout time.Duration) (LookupResult, error) {
	return c.postState(ctx, "down", timeout)
}

func (c *RendezvousClient) postState(ctx context.Context, state string, timeout time.Duration) (LookupResult, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	form, err := proto.BuildForm(c.clientPriv, c.serverPub, c.psk, state, c.now())
	if err != nil {
		return LookupResult{Status: "form_error"}, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.profile.RendezvousURL, strings.NewReader(form.Encode()))
	if err != nil {
		return LookupResult{Status: "request_error"}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if strings.TrimSpace(c.profile.SNI) != "" {
		req.Host = strings.TrimSpace(c.profile.SNI)
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   tlsmanager.ClientTLSConfig(c.sniHost, c.profile.Pins),
		DialContext:       c.dialContext,
	}
	defer tr.CloseIdleConnections()

	hc := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}

	resp, err := hc.Do(req)
	latency := time.Since(start)
	if err != nil {
		return LookupResult{Latency: latency, Status: "network_error"}, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxRendezvousRespBody))
	if err != nil {
		return LookupResult{Latency: latency, Status: "read_error"}, err
	}
	if resp.StatusCode != http.StatusOK {
		return LookupResult{Latency: latency, Status: fmt.Sprintf("http_%d", resp.StatusCode)},
			fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	port, epoch, retry := proto.ParsePage(string(bodyBytes))
	if port == 0 {
		return LookupResult{
			Epoch:   epoch,
			Retry:   retry,
			Latency: latency,
			Status:  "empty_node",
		}, errors.New("rendezvous returned empty data-node")
	}

	return LookupResult{
		Port:    port,
		Epoch:   epoch,
		Retry:   retry,
		Latency: latency,
		Status:  "ok",
	}, nil
}

// RunMonitor executes the read-first self-healing loop until ctx is canceled.
func (c *RendezvousClient) RunMonitor(ctx context.Context, cb MonitorCallbacks) {
	ticker := time.NewTicker(c.timing.TickInterval)
	defer ticker.Stop()

	var (
		lastRefresh    time.Time
		lastReport     time.Time
		nextAttempt    time.Time
		backoff        time.Duration
		prevRx         uint64
		prevTx         uint64
		lastRxGrowth   time.Time
		txOnlySince    time.Time
		trafficInit    bool
		unhealthyCount int
	)

	logf := cb.Logf
	if logf == nil {
		logf = func(string, string) {}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := c.now()
			activePort := cb.ActivePort()
			lastHS, hasHS := cb.HandshakeStatus()
			connectedAt := cb.ConnectedAt()

			dpiBlackhole := false
			if cb.TrafficStats != nil {
				rx, tx := cb.TrafficStats()
				if !trafficInit {
					prevRx, prevTx = rx, tx
					trafficInit = true
					if rx > 0 {
						lastRxGrowth = now
					}
				} else {
					if rx > prevRx {
						lastRxGrowth = now
						txOnlySince = time.Time{}
					} else if tx > prevTx {
						if txOnlySince.IsZero() {
							txOnlySince = now
						} else if hasHS && now.Sub(txOnlySince) >= c.timing.DPIBlackholeWindow {
							dpiBlackhole = true
						}
					}
					if rx < prevRx || tx < prevTx {
						txOnlySince = time.Time{}
					}
					prevRx, prevTx = rx, tx
				}
			}

			healthy := false
			if !dpiBlackhole {
				if hasHS && now.Sub(lastHS) < c.timing.UnhealthyAfter {
					healthy = true
				} else if !lastRxGrowth.IsZero() && now.Sub(lastRxGrowth) < c.timing.UnhealthyAfter {
					healthy = true
				} else if !hasHS && !connectedAt.IsZero() && now.Sub(connectedAt) < c.timing.StartupGrace {
					healthy = true
				}
			}

			if healthy {
				backoff = 0
				nextAttempt = time.Time{}
				unhealthyCount = 0
				if lastRefresh.IsZero() || now.Sub(lastRefresh) >= c.timing.RefreshGap {
					res, err := c.Lookup(ctx, 5*time.Second)
					lastRefresh = now
					if cb.OnEvent != nil {
						cb.OnEvent(res, err)
					}
					if err == nil && res.Port > 0 && res.Port != activePort {
						if applyErr := cb.OnNewPort(res.Port, res.Epoch, "periodic-refresh"); applyErr != nil {
							logf("WARN", fmt.Sprintf("apply refreshed port %d failed: %v", res.Port, applyErr))
						}
					}
				}
				continue
			}

			unhealthyCount++
			if dpiBlackhole && cb.OnDPIBlackhole != nil {
				logf("WARN", fmt.Sprintf("detected suspected UDP DPI blackhole (tx growing with 0 rx for %s after handshake)", now.Sub(txOnlySince).Round(time.Second)))
				if cb.OnDPIBlackhole("post-handshake UDP blackhole") {
					backoff = 0
					nextAttempt = time.Time{}
					txOnlySince = time.Time{}
					unhealthyCount = 0
					continue
				}
			}

			if cb.IsTLS443Active != nil && cb.IsTLS443Active() {
				// While on :443 TLS tunnel, never send state=down to rotate the server's UDP port.
				continue
			}

			if !nextAttempt.IsZero() && now.Before(nextAttempt) {
				continue
			}

			// Step 1: Read-only lookup FIRST to see if the server already rotated for another peer.
			readRes, readErr := c.Lookup(ctx, 5*time.Second)
			if cb.OnEvent != nil {
				cb.OnEvent(readRes, readErr)
			}
			if readErr == nil && readRes.Port > 0 && readRes.Port != activePort {
				backoff = 0
				nextAttempt = time.Time{}
				txOnlySince = time.Time{}
				if applyErr := cb.OnNewPort(readRes.Port, readRes.Epoch, "read-check"); applyErr != nil {
					logf("WARN", fmt.Sprintf("apply read-check port %d failed: %v", readRes.Port, applyErr))
				}
				continue
			}

			if !lastReport.IsZero() && now.Sub(lastReport) < c.timing.MinReportGap {
				continue
			}

			// Step 2: Port did not change remotely -> report down to request rotation.
			lastReport = now
			downRes, downErr := c.ReportDown(ctx, 8*time.Second)
			if ctx.Err() != nil {
				return
			}
			if cb.OnEvent != nil {
				cb.OnEvent(downRes, downErr)
			}
			if downErr == nil && downRes.Port > 0 && downRes.Port != activePort {
				backoff = 0
				nextAttempt = time.Time{}
				txOnlySince = time.Time{}
				if applyErr := cb.OnNewPort(downRes.Port, downRes.Epoch, "report-down"); applyErr != nil {
					logf("WARN", fmt.Sprintf("apply rotated port %d failed: %v", downRes.Port, applyErr))
				}
				continue
			}

			// If UDP remains unhealthy after rotation didn't help (e.g., server gate or ISP UDP drop),
			// allow controller to switch to :443 TLS tunnel fallback in auto mode.
			if unhealthyCount >= 2 && cb.OnDPIBlackhole != nil {
				if cb.OnDPIBlackhole("udp handshake/rotation failed") {
					backoff = 0
					nextAttempt = time.Time{}
					txOnlySince = time.Time{}
					unhealthyCount = 0
					continue
				}
			}

			if backoff == 0 {
				backoff = c.timing.BaseBackoff
			} else {
				backoff *= 2
				if backoff > c.timing.MaxBackoff {
					backoff = c.timing.MaxBackoff
				}
			}
			delay := backoff
			if downRes.Retry > delay {
				delay = downRes.Retry
			}
			if delay > c.timing.MaxBackoff {
				delay = c.timing.MaxBackoff
			}
			nextAttempt = now.Add(delay)
			logf("WARN", fmt.Sprintf("rendezvous down report did not rotate port (retry in %s, err=%v)", delay.Round(time.Second), downErr))
		}
	}
}
