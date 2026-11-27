package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Runtime owns the client Controller and the local management Web UI server.
type Runtime struct {
	ctrl *Controller
	web  *WebServer

	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	wg      sync.WaitGroup
	stopped bool
}

// NewRuntime creates a Client Runtime from opts.
func NewRuntime(opts ControllerOptions) (*Runtime, error) {
	ctrl, err := NewController(opts)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		ctrl: ctrl,
		web:  NewWebServer(ctrl),
	}, nil
}

// Start binds the local Web UI listener and begins serving control requests.
func (r *Runtime) Start(ctx context.Context) error {
	addr := strings.TrimSpace(r.ctrl.opts.WebListenOverride)
	if addr == "" {
		addr = r.ctrl.Store().Snapshot().WebListenAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen client Web UI %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           r.web.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	r.ctrl.SetBoundWebAddr(ln.Addr().String())

	r.mu.Lock()
	r.ln = ln
	r.srv = srv
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			r.ctrl.Logs().Error("web", "client Web UI server exited: %v", err)
		}
	}()

	r.ctrl.Logs().Info("runtime", "client Web UI listening at http://%s", ln.Addr().String())

	if ctx != nil && ctx.Done() != nil {
		go func() {
			<-ctx.Done()
			_ = r.Stop(context.Background())
		}()
	}
	return nil
}

// Stop gracefully shuts down the Web UI listener and disconnects any active VPN session.
func (r *Runtime) Stop(ctx context.Context) error {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return nil
	}
	r.stopped = true
	srv := r.srv
	ln := r.ln
	r.srv = nil
	r.ln = nil
	r.mu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
	}

	if srv != nil {
		_ = srv.Shutdown(ctx)
	} else if ln != nil {
		_ = ln.Close()
	}
	r.wg.Wait()
	r.ctrl.Disconnect()
	return nil
}

// Controller returns the wrapped client Controller.
func (r *Runtime) Controller() *Controller { return r.ctrl }

// WebURL returns the bound base URL for the embedded local console.
func (r *Runtime) WebURL() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return ""
	}
	return "http://" + r.ln.Addr().String()
}

// UIToken returns the client Web UI authentication token.
func (r *Runtime) UIToken() string {
	return r.ctrl.Store().Snapshot().UIToken
}
