package client

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	clientweb "wgx/web/client"
)

const (
	clientSessionCookie = "wgx_cli_session"
	clientSessionTTL    = 24 * time.Hour
	maxClientJSONBody   = 1 << 20
)

// WebServer exposes the embedded local client Web console and JSON control API.
type WebServer struct {
	ctrl     *Controller
	sessMu   sync.Mutex
	sessions map[string]time.Time
	mux      *http.ServeMux
}

// NewWebServer constructs a WebServer wired to ctrl.
func NewWebServer(ctrl *Controller) *WebServer {
	ws := &WebServer{
		ctrl:     ctrl,
		sessions: make(map[string]time.Time),
	}
	ws.mux = ws.buildMux()
	return ws
}

// Handler returns the root http.Handler enforcing auth, tray ?token= login, and CSRF checks.
func (w *WebServer) Handler() http.Handler {
	return w.mux
}

func (w *WebServer) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	staticFS := fs.FS(clientweb.Assets)
	fileServer := http.FileServer(http.FS(staticFS))

	mux.HandleFunc("GET /", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
				st := w.ctrl.Store().Snapshot()
				if constantTimeTokenEqual(tok, st.UIToken) {
					w.issueSessionCookie(rw)
					http.Redirect(rw, r, "/", http.StatusFound)
					return
				}
			}
		}
		fileServer.ServeHTTP(rw, r)
	})

	mux.HandleFunc("GET /api/auth/check", w.handleAuthCheck)
	mux.HandleFunc("POST /api/login", w.handleLogin)
	mux.HandleFunc("POST /api/logout", w.handleLogout)

	mux.Handle("GET /api/status", w.requireAuth(w.handleStatus))
	mux.Handle("POST /api/import", w.requireAuth(w.handleImport))
	mux.Handle("POST /api/connect", w.requireAuth(w.handleConnect))
	mux.Handle("POST /api/disconnect", w.requireAuth(w.handleDisconnect))
	mux.Handle("POST /api/recover", w.requireAuth(w.handleRecover))

	mux.Handle("GET /api/routing", w.requireAuth(w.handleGetRouting))
	mux.Handle("POST /api/routing", w.requireAuth(w.handleSaveRouting))
	mux.Handle("POST /api/routing/preview", w.requireAuth(w.handlePreviewRouting))

	mux.Handle("GET /api/diagnostics", w.requireAuth(w.handleDiagnostics))
	mux.Handle("GET /api/logs", w.requireAuth(w.handleLogs))
	return mux
}

func (w *WebServer) requireAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		st := w.ctrl.Store().Snapshot()

		if hdrTok := strings.TrimSpace(r.Header.Get("X-WGX-Token")); hdrTok != "" {
			if constantTimeTokenEqual(hdrTok, st.UIToken) {
				next(rw, r)
				return
			}
			writeClientError(rw, http.StatusUnauthorized, "invalid UI token")
			return
		}

		if w.hasValidSession(r) {
			if isClientMutating(r.Method) && r.Header.Get("X-WGX-CSRF") != "1" {
				writeClientError(rw, http.StatusForbidden, "missing X-WGX-CSRF header")
				return
			}
			next(rw, r)
			return
		}

		writeClientError(rw, http.StatusUnauthorized, "authentication required")
	})
}

func (w *WebServer) handleAuthCheck(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Cache-Control", "no-store")
	st := w.ctrl.Store().Snapshot()
	hdrTok := strings.TrimSpace(r.Header.Get("X-WGX-Token"))
	authed := (hdrTok != "" && constantTimeTokenEqual(hdrTok, st.UIToken)) || w.hasValidSession(r)
	writeClientJSON(rw, http.StatusOK, map[string]bool{"authenticated": authed})
}

func (w *WebServer) handleLogin(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeClientJSON(rw, r, &req); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	st := w.ctrl.Store().Snapshot()
	if !constantTimeTokenEqual(strings.TrimSpace(req.Token), st.UIToken) {
		writeClientError(rw, http.StatusUnauthorized, "访问令牌不正确")
		return
	}
	w.issueSessionCookie(rw)
	writeClientJSON(rw, http.StatusOK, map[string]bool{"authenticated": true})
}

func (w *WebServer) handleLogout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(clientSessionCookie); err == nil && c.Value != "" {
		w.sessMu.Lock()
		delete(w.sessions, c.Value)
		w.sessMu.Unlock()
	}
	http.SetCookie(rw, &http.Cookie{
		Name:     clientSessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeClientJSON(rw, http.StatusOK, map[string]bool{"ok": true})
}

func (w *WebServer) issueSessionCookie(rw http.ResponseWriter) {
	sid, err := randomClientHex(24)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	w.sessMu.Lock()
	for k, exp := range w.sessions {
		if !exp.After(now) {
			delete(w.sessions, k)
		}
	}
	w.sessions[sid] = now.Add(clientSessionTTL)
	w.sessMu.Unlock()

	http.SetCookie(rw, &http.Cookie{
		Name:     clientSessionCookie,
		Value:    sid,
		Path:     "/",
		MaxAge:   int(clientSessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (w *WebServer) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(clientSessionCookie)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	now := time.Now().UTC()
	w.sessMu.Lock()
	defer w.sessMu.Unlock()
	exp, ok := w.sessions[c.Value]
	if !ok || !exp.After(now) {
		delete(w.sessions, c.Value)
		return false
	}
	return true
}

func (w *WebServer) handleStatus(rw http.ResponseWriter, _ *http.Request) {
	writeClientJSON(rw, http.StatusOK, w.ctrl.Status())
}

func (w *WebServer) handleImport(rw http.ResponseWriter, r *http.Request) {
	var req struct {
		URI string `json:"uri"`
	}
	if err := decodeClientJSON(rw, r, &req); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := w.ctrl.ImportURI(req.URI); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"status": w.ctrl.Status()})
}

func (w *WebServer) handleConnect(rw http.ResponseWriter, r *http.Request) {
	if err := w.ctrl.Connect(r.Context()); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"status": w.ctrl.Status()})
}

func (w *WebServer) handleDisconnect(rw http.ResponseWriter, _ *http.Request) {
	w.ctrl.Disconnect()
	writeClientJSON(rw, http.StatusOK, map[string]any{"status": w.ctrl.Status()})
}

func (w *WebServer) handleRecover(rw http.ResponseWriter, _ *http.Request) {
	if err := w.ctrl.EmergencyRecover(); err != nil {
		writeClientError(rw, http.StatusInternalServerError, err.Error())
		return
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"status": w.ctrl.Status()})
}

func (w *WebServer) handleGetRouting(rw http.ResponseWriter, _ *http.Request) {
	st := w.ctrl.Store().Snapshot()
	writeClientJSON(rw, http.StatusOK, RoutingUpdate{
		TransportMode:         st.TransportMode,
		RouteMode:             st.RouteMode,
		CustomMode:            st.CustomMode,
		CustomExcludeLAN:      st.CustomExcludeLAN,
		CustomCIDRs:           st.CustomCIDRs,
		CustomDomains:         st.CustomDomains,
		SafeConnect:           st.SafeConnect,
		SafeConnectTimeoutSec: st.SafeConnectTimeoutSec,
		KillSwitch:            st.KillSwitch,
		DNSProxyEnabled:       st.DNSProxyEnabled,
		DNSProxyListenAddr:    st.DNSProxyListenAddr,
		DirectDNS:             st.DirectDNS,
		LocalProxyEnabled:     st.LocalProxyEnabled,
		LocalProxyAddr:        st.LocalProxyAddr,
		LocalProxyMode:        st.LocalProxyMode,
	})
}

func (w *WebServer) handleSaveRouting(rw http.ResponseWriter, r *http.Request) {
	var req RoutingUpdate
	if err := decodeClientJSON(rw, r, &req); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	if err := w.ctrl.SaveRouting(req); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"status": w.ctrl.Status()})
}

func (w *WebServer) handlePreviewRouting(rw http.ResponseWriter, r *http.Request) {
	var req RoutingUpdate
	if err := decodeClientJSON(rw, r, &req); err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	routes, err := w.ctrl.PreviewRoutes(req)
	if err != nil {
		writeClientError(rw, http.StatusBadRequest, err.Error())
		return
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"routes": routes})
}

func (w *WebServer) handleDiagnostics(rw http.ResponseWriter, _ *http.Request) {
	writeClientJSON(rw, http.StatusOK, w.ctrl.ExportDiagnostics())
}

func (w *WebServer) handleLogs(rw http.ResponseWriter, r *http.Request) {
	limit := 200
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 2000 {
			limit = n
		}
	}
	writeClientJSON(rw, http.StatusOK, map[string]any{"entries": w.ctrl.Logs().Entries(limit)})
}

func constantTimeTokenEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isClientMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func decodeClientJSON(rw http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(rw, r.Body, maxClientJSONBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	return nil
}

func writeClientJSON(rw http.ResponseWriter, status int, payload any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(payload)
}

func writeClientError(rw http.ResponseWriter, status int, msg string) {
	writeClientJSON(rw, status, map[string]string{"error": msg})
}
