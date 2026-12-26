package server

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
	upstreamDefaultTickInterval   = 10 * time.Second
	upstreamDefaultUnhealthyAfter = 180 * time.Second
	upstreamDefaultStartupGrace   = 20 * time.Second
	upstreamDefaultRefreshGap     = 5 * time.Minute
	upstreamDefaultMinReportGap   = 30 * time.Second
	upstreamDefaultBaseBackoff    = 30 * time.Second
	upstreamDefaultMaxBackoff     = 5 * time.Minute
	upstreamMaxRespBody           = 1 << 20
)

// UpstreamLookupResult summarizes one HTTPS rendezvous request from Hop 1 to Hop 2.
type UpstreamLookupResult struct {
	Port    uint16        `json:"port"`
	Epoch   int64         `json:"epoch"`
	Retry   time.Duration `json:"retry"`
	Latency time.Duration `json:"latency"`
	Status  string        `json:"status"`
	At      time.Time     `json:"at"`
}

// UpstreamRendezvousTiming overrides polling intervals (primarily for deterministic tests).
type UpstreamRendezvousTiming struct {
	TickInterval   time.Duration
	UnhealthyAfter time.Duration
	StartupGrace   time.Duration
	RefreshGap     time.Duration
	MinReportGap   time.Duration
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
}

type upstreamMonitorCallbacks struct {
	ActivePort      func() uint16
	HandshakeStatus func() (time.Time, bool)
	TrafficStats    func() (rxBytes, txBytes uint64)
	StartedAt       func() time.Time
	OnNewPort       func(port uint16, epoch int64, source string) error
	OnEvent         func(res UpstreamLookupResult, err error)
	Logf            func(level, msg string)
}

type upstreamRendezvousClient struct {
	profile     proto.PairingPayload
	clientPriv  proto.Key
	serverPub   proto.Key
	psk         proto.Key
	sniHost     string
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	timing      UpstreamRendezvousTiming
	now         func() time.Time
}

func newUpstreamRendezvousClient(profile proto.PairingPayload, timing UpstreamRendezvousTiming) (*upstreamRendezvousClient, error) {
	return newUpstreamRendezvousClientWithDial(profile, nil, timing)
}

func newUpstreamRendezvousClientWithDial(
	profile proto.PairingPayload,
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error),
	timing UpstreamRendezvousTiming,
) (*upstreamRendezvousClient, error) {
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
		timing.TickInterval = upstreamDefaultTickInterval
	}
	if timing.UnhealthyAfter <= 0 {
		timing.UnhealthyAfter = upstreamDefaultUnhealthyAfter
	}
	if timing.StartupGrace <= 0 {
		timing.StartupGrace = upstreamDefaultStartupGrace
	}
	if timing.RefreshGap <= 0 {
		timing.RefreshGap = upstreamDefaultRefreshGap
	}
	if timing.MinReportGap <= 0 {
		timing.MinReportGap = upstreamDefaultMinReportGap
	}
	if timing.BaseBackoff <= 0 {
		timing.BaseBackoff = upstreamDefaultBaseBackoff
	}
	if timing.MaxBackoff <= 0 {
		timing.MaxBackoff = upstreamDefaultMaxBackoff
	}

	return &upstreamRendezvousClient{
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

func (c *upstreamRendezvousClient) Lookup(ctx context.Context, timeout time.Duration) (UpstreamLookupResult, error) {
	return c.postState(ctx, "", timeout)
}

func (c *upstreamRendezvousClient) ReportDown(ctx context.Context, timeout time.Duration) (UpstreamLookupResult, error) {
	return c.postState(ctx, "down", timeout)
}

func (c *upstreamRendezvousClient) postState(ctx context.Context, state string, timeout time.Duration) (UpstreamLookupResult, error) {
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	now := c.now()
	start := time.Now()
	form, err := proto.BuildForm(c.clientPriv, c.serverPub, c.psk, state, now)
	if err != nil {
		return UpstreamLookupResult{Status: "form_error", At: now}, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.profile.RendezvousURL, strings.NewReader(form.Encode()))
	if err != nil {
		return UpstreamLookupResult{Status: "request_error", At: now}, err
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
		return UpstreamLookupResult{Latency: latency, Status: "network_error", At: now}, err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, upstreamMaxRespBody))
	if err != nil {
		return UpstreamLookupResult{Latency: latency, Status: "read_error", At: now}, err
	}
	if resp.StatusCode != http.StatusOK {
		return UpstreamLookupResult{
			Latency: latency,
			Status:  fmt.Sprintf("http_%d", resp.StatusCode),
			At:      now,
		}, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	port, epoch, retry := proto.ParsePage(string(bodyBytes))
	if port == 0 {
		return UpstreamLookupResult{
			Epoch:   epoch,
			Retry:   retry,
			Latency: latency,
			Status:  "empty_node",
			At:      now,
		}, errors.New("upstream rendezvous returned empty data-node")
	}

	return UpstreamLookupResult{
		Port:    port,
		Epoch:   epoch,
		Retry:   retry,
		Latency: latency,
		Status:  "ok",
		At:      now,
	}, nil
}

func (c *upstreamRendezvousClient) RunMonitor(ctx context.Context, cb upstreamMonitorCallbacks) {
	ticker := time.NewTicker(c.timing.TickInterval)
	defer ticker.Stop()

	var (
		lastRefresh  time.Time
		lastReport   time.Time
		nextAttempt  time.Time
		backoff      time.Duration
		prevRx       uint64
		lastRxGrowth time.Time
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
			startedAt := cb.StartedAt()

			if cb.TrafficStats != nil {
				rx, _ := cb.TrafficStats()
				if rx > prevRx {
					prevRx = rx
					lastRxGrowth = now
				} else if rx < prevRx {
					prevRx = rx
				}
			}

			healthy := false
			if hasHS && now.Sub(lastHS) < c.timing.UnhealthyAfter {
				healthy = true
			} else if !lastRxGrowth.IsZero() && now.Sub(lastRxGrowth) < c.timing.UnhealthyAfter {
				healthy = true
			} else if !hasHS && !startedAt.IsZero() && now.Sub(startedAt) < c.timing.StartupGrace {
				healthy = true
			}

			if healthy {
				backoff = 0
				nextAttempt = time.Time{}
				if lastRefresh.IsZero() || now.Sub(lastRefresh) >= c.timing.RefreshGap {
					res, err := c.Lookup(ctx, 5*time.Second)
					lastRefresh = now
					if cb.OnEvent != nil {
						cb.OnEvent(res, err)
					}
					if err == nil && res.Port > 0 && res.Port != activePort {
						if applyErr := cb.OnNewPort(res.Port, res.Epoch, "periodic-refresh"); applyErr != nil {
							logf("WARN", fmt.Sprintf("apply refreshed Hop 2 port %d failed: %v", res.Port, applyErr))
						}
					}
				}
				continue
			}

			if !nextAttempt.IsZero() && now.Before(nextAttempt) {
				continue
			}

			// Step 1: Read-only lookup FIRST before reporting down to Hop 2.
			readRes, readErr := c.Lookup(ctx, 5*time.Second)
			if cb.OnEvent != nil {
				cb.OnEvent(readRes, readErr)
			}
			if readErr == nil && readRes.Port > 0 && readRes.Port != activePort {
				backoff = 0
				nextAttempt = time.Time{}
				if applyErr := cb.OnNewPort(readRes.Port, readRes.Epoch, "read-check"); applyErr != nil {
					logf("WARN", fmt.Sprintf("apply read-check Hop 2 port %d failed: %v", readRes.Port, applyErr))
				}
				continue
			}

			if !lastReport.IsZero() && now.Sub(lastReport) < c.timing.MinReportGap {
				continue
			}

			// Step 2: Hop 2 port unchanged -> report state=down to trigger rotation on Hop 2.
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
				if applyErr := cb.OnNewPort(downRes.Port, downRes.Epoch, "report-down"); applyErr != nil {
					logf("WARN", fmt.Sprintf("apply rotated Hop 2 port %d failed: %v", downRes.Port, applyErr))
				}
				continue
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
			logf("WARN", fmt.Sprintf("Hop 2 rendezvous down report did not rotate port (retry in %s, err=%v)", delay.Round(time.Second), downErr))
		}
	}
}
