//go:build windows

package tray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"wgx/internal/client"
	"wgx/pkg/proto"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procLoadIconW             = user32.NewProc("LoadIconW")
	procCreatePopupMenu       = user32.NewProc("CreatePopupMenu")
	procDestroyMenu           = user32.NewProc("DestroyMenu")
	procAppendMenuW           = user32.NewProc("AppendMenuW")
	procTrackPopupMenu        = user32.NewProc("TrackPopupMenu")
	procSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	procGetCursorPos          = user32.NewProc("GetCursorPos")
	procRegisterWindowMessage = user32.NewProc("RegisterWindowMessageW")
	procFindWindowW           = user32.NewProc("FindWindowW")
	procShellNotifyIconW      = shell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
)

const (
	trayWindowClass = "WgxClientTrayClass"
	trayMutexName   = `Local\WgxClientTraySingleton`

	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmUser          = 0x0400
	wmTrayCallback  = wmUser + 1
	wmShowWebUI     = wmUser + 2
	wmApplyState    = wmUser + 3
	wmRetryAddIcon  = wmUser + 4
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd     = 0x00000000
	nimModify  = 0x00000001
	nimDelete  = 0x00000002
	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString       = 0x00000000
	mfGrayed       = 0x00000001
	mfDisabled     = 0x00000002
	mfChecked      = 0x00000008
	mfSeparator    = 0x00000800
	tpmRightButton = 0x0002

	cmdOpenWeb       = 1001
	cmdConnectToggle = 1002
	cmdModeExclude   = 1003
	cmdModeGlobal    = 1004
	cmdModeCustom    = 1005
	cmdRecover       = 1006
	cmdExitTray      = 1007
)

// Options configures how the tray companion locates and talks to the local client console.
type Options struct {
	DataDir string
	WebURL  string
	Token   string
}

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	hwnd    windows.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             windows.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     windows.Handle
}

type trayVisualState struct {
	iconState IconState
	tooltip   string
	menuTitle string
	connected bool
	routeMode proto.RouteMode
	online    bool
}

type trayApp struct {
	dataDir string
	webURL  string
	token   string
	httpCli *http.Client

	hwnd      windows.Handle
	hInst     windows.Handle
	icons     map[IconState]windows.Handle
	fallback  windows.Handle
	iconAdded bool

	mu         sync.Mutex
	visual     trayVisualState
	applied    trayVisualState
	hasApplied bool
	lastOpenAt time.Time
}

// Run starts the system tray icon loop and blocks until ctx is cancelled or the user exits the tray.
func Run(ctx context.Context, opts Options) error {
	if opts.Token == "" {
		mutexPtr, _ := windows.UTF16PtrFromString(trayMutexName)
		hMutex, mErr := windows.CreateMutex(nil, false, mutexPtr)
		if errors.Is(mErr, windows.ERROR_ALREADY_EXISTS) {
			classPtr, _ := windows.UTF16PtrFromString(trayWindowClass)
			existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(classPtr)), 0)
			if existing != 0 {
				procPostMessageW.Call(existing, wmShowWebUI, 0, 0)
			}
			if hMutex != 0 {
				_ = windows.CloseHandle(hMutex)
			}
			return nil
		}
		if hMutex != 0 {
			defer windows.CloseHandle(hMutex)
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	app := &trayApp{
		dataDir: opts.DataDir,
		webURL:  strings.TrimRight(strings.TrimSpace(opts.WebURL), "/"),
		token:   strings.TrimSpace(opts.Token),
		httpCli: &http.Client{Timeout: 4 * time.Second},
		icons:   make(map[IconState]windows.Handle),
		visual: trayVisualState{
			iconState: IconStandby,
			tooltip:   "WGX VPN · 待机未连接",
			menuTitle: "状态：正在检测...",
		},
	}

	hMod, _, _ := procGetModuleHandleW.Call(0)
	app.hInst = windows.Handle(hMod)
	app.initIcons()
	defer app.destroyIcons()

	msgTaskbarCreated, _, _ := procRegisterWindowMessage.Call(
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("TaskbarCreated"))),
	)

	className := windows.StringToUTF16Ptr(trayWindowClass)
	wndProc := windows.NewCallback(func(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
		if msgTaskbarCreated != 0 && uint32(msgTaskbarCreated) == msg {
			app.ensureIconAdded()
			app.applyVisualToTray(true)
			return 0
		}
		switch msg {
		case wmTrayCallback:
			switch uint32(lParam) {
			case wmLButtonUp, wmLButtonDblClk:
				app.openWebUISafe()
			case wmRButtonUp:
				app.showContextMenu(windows.Handle(hwnd))
			}
			return 0
		case wmShowWebUI:
			app.openWebUISafe()
			return 0
		case wmApplyState:
			app.applyVisualToTray(false)
			return 0
		case wmRetryAddIcon:
			if !app.iconAdded {
				app.ensureIconAdded()
			}
			return 0
		case wmCommand:
			app.handleMenuCommand(uint32(wParam & 0xffff), ctx)
			return 0
		case wmDestroy:
			procPostQuitMessage.Call(0)
			return 0
		}
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return ret
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     app.hInst,
		hIcon:         app.iconForState(IconAppBrand),
		lpszClassName: className,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW: %w", regErr)
	}

	hwndRaw, _, winErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("WGX Client Tray"))),
		0,
		0, 0, 0, 0,
		0, 0, uintptr(app.hInst), 0,
	)
	if hwndRaw == 0 {
		return fmt.Errorf("CreateWindowExW: %w", winErr)
	}
	app.hwnd = windows.Handle(hwndRaw)
	defer procDestroyWindow.Call(hwndRaw)

	app.ensureIconAdded()
	defer app.deleteTrayIcon()

	loopCtx, loopCancel := context.WithCancel(ctx)
	defer loopCancel()

	if !app.iconAdded {
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for i := 0; i < 30; i++ {
				select {
				case <-loopCtx.Done():
					return
				case <-ticker.C:
					if app.iconAdded {
						return
					}
					procPostMessageW.Call(uintptr(app.hwnd), wmRetryAddIcon, 0, 0)
				}
			}
		}()
	}

	go func() {
		app.refreshStatusOnce()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				app.refreshStatusOnce()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		procPostMessageW.Call(uintptr(app.hwnd), wmDestroy, 0, 0)
	}()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
	return nil
}

func (a *trayApp) initIcons() {
	size := preferredTrayIconSize()
	for _, st := range []IconState{IconStandby, IconConnecting, IconConnected, IconOffline} {
		if h, err := CreateStateHICON(size, st); err == nil && h != 0 {
			a.icons[st] = h
		}
	}
	// Fallback to embedded PE resource icon ID=1 (never unstyled IDI_APPLICATION).
	hRes, _, _ := procLoadIconW.Call(uintptr(a.hInst), uintptr(1))
	a.fallback = windows.Handle(hRes)
}

func (a *trayApp) destroyIcons() {
	for _, h := range a.icons {
		DestroyIconHandle(h)
	}
	a.icons = nil
}

func (a *trayApp) iconForState(state IconState) windows.Handle {
	if state == IconAppBrand {
		if a.fallback != 0 {
			return a.fallback
		}
		if h, ok := a.icons[IconStandby]; ok && h != 0 {
			return h
		}
	}
	if h, ok := a.icons[state]; ok && h != 0 {
		return h
	}
	if a.fallback != 0 {
		return a.fallback
	}
	return 0
}

func (a *trayApp) buildNID(state IconState, tip string) notifyIconDataW {
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = a.hwnd
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = a.iconForState(state)
	copyUTF16(nid.szTip[:], tip)
	return nid
}

func (a *trayApp) ensureIconAdded() {
	a.mu.Lock()
	vis := a.visual
	a.mu.Unlock()

	nid := a.buildNID(vis.iconState, vis.tooltip)
	ok, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	if ok != 0 {
		a.iconAdded = true
		a.mu.Lock()
		a.applied = vis
		a.hasApplied = true
		a.mu.Unlock()
	}
}

func (a *trayApp) applyVisualToTray(force bool) {
	if !a.iconAdded {
		a.ensureIconAdded()
		return
	}

	a.mu.Lock()
	vis := a.visual
	same := a.hasApplied && !force &&
		a.applied.iconState == vis.iconState &&
		a.applied.tooltip == vis.tooltip
	a.mu.Unlock()
	if same {
		return
	}

	nid := a.buildNID(vis.iconState, vis.tooltip)
	ok, _, _ := procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
	if ok == 0 {
		// Explorer may have restarted or dropped the icon; re-add cleanly.
		ok2, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		if ok2 == 0 {
			return
		}
	}
	a.mu.Lock()
	a.applied = vis
	a.hasApplied = true
	a.mu.Unlock()
}

func (a *trayApp) deleteTrayIcon() {
	if !a.iconAdded || a.hwnd == 0 {
		return
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = a.hwnd
	nid.uID = 1
	procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	a.iconAdded = false
}

func (a *trayApp) resolveEndpoint() (string, string, error) {
	if a.webURL != "" && a.token != "" {
		return a.webURL, a.token, nil
	}
	if a.dataDir == "" {
		if a.webURL != "" {
			return a.webURL, a.token, nil
		}
		return "", "", errors.New("client data directory not configured")
	}

	cfgPath := filepath.Join(a.dataDir, "client.json")
	st, err := client.LoadExistingClientState(cfgPath)
	if err != nil {
		if a.webURL != "" {
			return a.webURL, a.token, nil
		}
		return "", "", err
	}

	url := a.webURL
	if url == "" {
		addr := strings.TrimSpace(st.WebListenAddr)
		if addr == "" {
			addr = "127.0.0.1:19091"
		}
		url = "http://" + addr
	}
	tok := a.token
	if tok == "" {
		tok = strings.TrimSpace(st.UIToken)
	}
	return url, tok, nil
}

func (a *trayApp) refreshStatusOnce() {
	st, err := a.fetchStatus()
	vis := classifyVisualState(st, err)

	a.mu.Lock()
	changed := !a.hasApplied ||
		a.visual.iconState != vis.iconState ||
		a.visual.tooltip != vis.tooltip ||
		a.visual.menuTitle != vis.menuTitle ||
		a.visual.connected != vis.connected ||
		a.visual.routeMode != vis.routeMode
	a.visual = vis
	a.mu.Unlock()

	if changed && a.hwnd != 0 {
		procPostMessageW.Call(uintptr(a.hwnd), wmApplyState, 0, 0)
	}
}

func classifyVisualState(st client.StatusSnapshot, err error) trayVisualState {
	if err != nil {
		return trayVisualState{
			iconState: IconOffline,
			tooltip:   "WGX VPN · 后台服务未运行",
			menuTitle: "状态：后台服务未运行",
			online:    false,
		}
	}

	switch st.ConnectionState {
	case client.StateConnected:
		ip := ""
		if st.ProfileSummary != nil {
			ip = strings.TrimSpace(st.ProfileSummary.ClientIP)
			if slash := strings.IndexByte(ip, '/'); slash > 0 {
				ip = ip[:slash]
			}
		}
		tip := "WGX VPN · 已连接"
		menu := "状态：已连接"
		if ip != "" {
			tip = fmt.Sprintf("WGX VPN · 已连接 (%s)", ip)
			menu = fmt.Sprintf("状态：已连接 (%s)", ip)
		}
		return trayVisualState{
			iconState: IconConnected,
			tooltip:   tip,
			menuTitle: menu,
			connected: true,
			routeMode: st.RouteMode,
			online:    true,
		}
	case client.StateDisconnected:
		return trayVisualState{
			iconState: IconStandby,
			tooltip:   "WGX VPN · 待机未连接",
			menuTitle: "状态：待机未连接",
			connected: false,
			routeMode: st.RouteMode,
			online:    true,
		}
	default:
		return trayVisualState{
			iconState: IconConnecting,
			tooltip:   fmt.Sprintf("WGX VPN · 连接中 (%s)", st.ConnectionState),
			menuTitle: fmt.Sprintf("状态：连接中 (%s)", st.ConnectionState),
			connected: true,
			routeMode: st.RouteMode,
			online:    true,
		}
	}
}

func (a *trayApp) showContextMenu(hwnd windows.Handle) {
	// Quick non-blocking snapshot; trigger background refresh on menu open.
	go a.refreshStatusOnce()

	a.mu.Lock()
	vis := a.visual
	a.mu.Unlock()

	hMenuRaw, _, _ := procCreatePopupMenu.Call()
	if hMenuRaw == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenuRaw)

	appendItem := func(flags uintptr, id uintptr, label string) {
		procAppendMenuW.Call(hMenuRaw, flags, id, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(label))))
	}

	appendItem(mfString|mfGrayed|mfDisabled, 0, vis.menuTitle)
	procAppendMenuW.Call(hMenuRaw, mfSeparator, 0, 0)
	appendItem(mfString, cmdOpenWeb, "打开控制台 (Web UI)")
	if vis.online && vis.connected {
		appendItem(mfString, cmdConnectToggle, "断开连接")
	} else {
		appendItem(mfString, cmdConnectToggle, "一键连接")
	}
	procAppendMenuW.Call(hMenuRaw, mfSeparator, 0, 0)

	exclFlags := uintptr(mfString)
	globFlags := uintptr(mfString)
	custFlags := uintptr(mfString)
	if vis.online {
		switch vis.routeMode {
		case proto.RouteModeExcludeLAN:
			exclFlags |= mfChecked
		case proto.RouteModeGlobal:
			globFlags |= mfChecked
		case proto.RouteModeCustom:
			custFlags |= mfChecked
		}
	}
	appendItem(exclFlags, cmdModeExclude, "分流：排除局域网 (推荐)")
	appendItem(globFlags, cmdModeGlobal, "分流：全代理 (含局域网)")
	appendItem(custFlags, cmdModeCustom, "分流：自定义规则")
	procAppendMenuW.Call(hMenuRaw, mfSeparator, 0, 0)
	appendItem(mfString, cmdRecover, "一键恢复物理网络")
	appendItem(mfString, cmdExitTray, "退出托盘")

	var pt winPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(uintptr(hwnd))
	procTrackPopupMenu.Call(hMenuRaw, tpmRightButton, uintptr(pt.X), uintptr(pt.Y), 0, uintptr(hwnd), 0)
	procPostMessageW.Call(uintptr(hwnd), wmNull, 0, 0)
}

func (a *trayApp) handleMenuCommand(cmdID uint32, ctx context.Context) {
	switch cmdID {
	case cmdOpenWeb:
		a.openWebUIForce()
	case cmdConnectToggle:
		go func() {
			st, err := a.fetchStatus()
			if err == nil && st.ConnectionState != client.StateDisconnected {
				_ = a.callAPI(http.MethodPost, "/api/disconnect", nil, nil)
			} else {
				_ = a.callAPI(http.MethodPost, "/api/connect", nil, nil)
			}
			a.scheduleBurstRefresh(ctx)
		}()
	case cmdModeExclude:
		go a.switchRouteModeAndRefresh(ctx, proto.RouteModeExcludeLAN)
	case cmdModeGlobal:
		go a.switchRouteModeAndRefresh(ctx, proto.RouteModeGlobal)
	case cmdModeCustom:
		go a.switchRouteModeAndRefresh(ctx, proto.RouteModeCustom)
	case cmdRecover:
		go func() {
			_ = a.callAPI(http.MethodPost, "/api/recover", nil, nil)
			a.scheduleBurstRefresh(ctx)
		}()
	case cmdExitTray:
		procPostMessageW.Call(uintptr(a.hwnd), wmDestroy, 0, 0)
	}
}

func (a *trayApp) switchRouteModeAndRefresh(ctx context.Context, mode proto.RouteMode) {
	var cur client.RoutingUpdate
	if err := a.callAPI(http.MethodGet, "/api/routing", nil, &cur); err != nil {
		return
	}
	cur.RouteMode = mode
	_ = a.callAPI(http.MethodPost, "/api/routing", cur, nil)
	a.scheduleBurstRefresh(ctx)
}

func (a *trayApp) scheduleBurstRefresh(ctx context.Context) {
	for _, d := range []time.Duration{400 * time.Millisecond, 1500 * time.Millisecond} {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
			a.refreshStatusOnce()
		}
	}
}

func (a *trayApp) openWebUISafe() {
	now := time.Now()
	a.mu.Lock()
	if now.Sub(a.lastOpenAt) < 800*time.Millisecond {
		a.mu.Unlock()
		return
	}
	a.lastOpenAt = now
	a.mu.Unlock()
	a.openWebUIForce()
}

func (a *trayApp) openWebUIForce() {
	base, tok, err := a.resolveEndpoint()
	if err != nil || base == "" {
		base = "http://127.0.0.1:19091"
	}
	target := base + "/"
	if tok != "" {
		target = fmt.Sprintf("%s/?token=%s", base, tok)
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", target).Start()
}

func (a *trayApp) fetchStatus() (client.StatusSnapshot, error) {
	var st client.StatusSnapshot
	err := a.callAPI(http.MethodGet, "/api/status", nil, &st)
	return st, err
}

func (a *trayApp) callAPI(method, path string, body any, dst any) error {
	base, tok, err := a.resolveEndpoint()
	if err != nil {
		return err
	}

	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, r)
	if err != nil {
		return err
	}
	if tok != "" {
		req.Header.Set("X-WGX-Token", tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if dst != nil {
		return json.NewDecoder(resp.Body).Decode(dst)
	}
	return nil
}

func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil || len(dst) == 0 {
		return
	}
	n := copy(dst[:len(dst)-1], u)
	dst[n] = 0
}
