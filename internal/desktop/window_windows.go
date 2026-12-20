//go:build windows

package desktop

import (
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
)

const (
	windowClassName = "KordonMainWindowClass"

	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsThickFrame  = 0x00040000
	wsMinimizeBox = 0x00020000
	wsAppStyle    = wsOverlapped | wsCaption | wsSysMenu | wsThickFrame | wsMinimizeBox

	swRestore = 9
	swShow    = 5

	wmDestroy       = 0x0002
	wmMove          = 0x0003
	wmSize          = 0x0005
	wmActivate      = 0x0006
	wmClose         = 0x0010
	wmGetMinMaxInfo = 0x0024
	wmMoving        = 0x0216
	wmDPIChanged    = 0x02E0
	wmNCLButtonDown = 0x00A1
	wmQuit          = 0x0012

	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010

	waInactive = 0

	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000

	smCxScreen = 0
	smCyScreen = 1

	dwmwaUseImmersiveDarkMode = 20
	dwmwaBorderColor          = 34
	dwmwaCaptionColor         = 35

	// Fluent 2 dark titlebar #171719 & border #323237 in Win32 COLORREF (0x00BBGGRR)
	bgColorRef     = 0x00191717
	borderColorRef = 0x00373232

	coinitApartmentThreaded = 0x2
	gaRoot                  = 2

	defaultWidth  = 780
	defaultHeight = 548
	minWidth      = 680
	minHeight     = 480
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")

	procGetModuleHandleW     = kernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procShowWindow           = user32.NewProc("ShowWindow")
	procUpdateWindow         = user32.NewProc("UpdateWindow")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procSetFocus             = user32.NewProc("SetFocus")
	procSetWindowPos         = user32.NewProc("SetWindowPos")
	procIsWindow             = user32.NewProc("IsWindow")
	procIsIconic             = user32.NewProc("IsIconic")
	procLoadImageW           = user32.NewProc("LoadImageW")
	procGetSystemMetrics     = user32.NewProc("GetSystemMetrics")
	procGetDpiForSystem      = user32.NewProc("GetDpiForSystem")
	procGetAncestor          = user32.NewProc("GetAncestor")
	procIsDialogMessageW     = user32.NewProc("IsDialogMessageW")
	procCreateSolidBrush     = gdi32.NewProc("CreateSolidBrush")
	procDwmSetWindowAttr     = dwmapi.NewProc("DwmSetWindowAttribute")
	procCoInitializeEx       = ole32.NewProc("CoInitializeEx")
	procCoUninitialize       = ole32.NewProc("CoUninitialize")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct{ x, y int32 }

type minMaxInfo struct {
	ptReserved     point
	ptMaxSize      point
	ptMaxPosition  point
	ptMinTrackSize point
	ptMaxTrackSize point
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type controllerVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	_              [21]uintptr // slots 3..23
	close          uintptr     // slot 24: ICoreWebView2Controller::Close
}

type controllerObj struct {
	vtbl *controllerVtbl
}

type winRect struct{ left, top, right, bottom int32 }

func rectFromLParam(lp uintptr) *winRect {
	var p unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&p)) = lp
	return (*winRect)(p)
}

func minMaxInfoFromLParam(lp uintptr) *minMaxInfo {
	// Convert Win32 LPARAM address passed to WndProc callback into typed pointer.
	var p unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&p)) = lp
	return (*minMaxInfo)(p)
}

type windowState struct {
	chromium      *edge.Chromium
	minTrackX     int32
	minTrackY     int32
	embedding     atomic.Bool
	closeDeferred atomic.Bool
}

var (
	registerOnce sync.Once
	wndProcPtr   uintptr
	stateMu      sync.RWMutex
	windowStates = map[uintptr]*windowState{}
)

func setWindowState(hwnd uintptr, st *windowState) {
	stateMu.Lock()
	if st == nil {
		delete(windowStates, hwnd)
	} else {
		windowStates[hwnd] = st
	}
	stateMu.Unlock()
}

func getWindowState(hwnd uintptr) *windowState {
	stateMu.RLock()
	st := windowStates[hwnd]
	stateMu.RUnlock()
	return st
}

func mainWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	st := getWindowState(hwnd)
	switch message {
	case wmMove, wmMoving:
		if st != nil && st.chromium != nil {
			_ = st.chromium.NotifyParentWindowPositionChanged()
		}
		return 0
	case wmNCLButtonDown:
		_, _, _ = procSetFocus.Call(hwnd)
		r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
		return r
	case wmSize:
		if st != nil && st.chromium != nil {
			st.chromium.Resize()
		}
		return 0
	case wmActivate:
		if wParam != waInactive && st != nil && st.chromium != nil {
			st.chromium.Focus()
		}
		return 0
	case wmGetMinMaxInfo:
		if st != nil && lParam != 0 {
			mmi := minMaxInfoFromLParam(lParam)
			mmi.ptMinTrackSize.x = st.minTrackX
			mmi.ptMinTrackSize.y = st.minTrackY
			return 0
		}
	case wmDPIChanged:
		if st != nil && lParam != 0 {
			newDPI := int(wParam & 0xFFFF)
			if newDPI >= 96 {
				st.minTrackX = int32((minWidth * newDPI) / 96)
				st.minTrackY = int32((minHeight * newDPI) / 96)
			}
			rc := rectFromLParam(lParam)
			_, _, _ = procSetWindowPos.Call(
				hwnd, 0,
				uintptr(rc.left), uintptr(rc.top),
				uintptr(rc.right-rc.left), uintptr(rc.bottom-rc.top),
				swpNoZOrder|swpNoActivate,
			)
			if st.chromium != nil {
				st.chromium.Resize()
			}
			return 0
		}
	case wmClose:
		// If WebView2 is inside chromium.Embed(hwnd)'s nested message loop, defer DestroyWindow until Embed returns
		// so go-webview2 never panics on a nil webview pointer when unwinding.
		if st != nil && st.embedding.Load() {
			st.closeDeferred.Store(true)
			return 0
		}
		// Closing the window destroys WebView2 so it uses 0 MB RAM while Kordon stays in the tray.
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		if st != nil && st.chromium != nil {
			closeWebViewController(st.chromium)
			st.chromium = nil
		}
		setWindowState(hwnd, nil)
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

// closeWebViewController invokes ICoreWebView2Controller::Close (vtable slot 24) and Release (slot 2)
// so msedgewebview2.exe exits cleanly whenever the user hides Kordon to the tray.
func closeWebViewController(ch *edge.Chromium) {
	if ch == nil {
		return
	}
	ctrl := ch.GetController()
	if ctrl != nil {
		obj := (*controllerObj)(unsafe.Pointer(ctrl))
		if obj != nil && obj.vtbl != nil {
			ptr := uintptr(unsafe.Pointer(ctrl))
			if obj.vtbl.close != 0 {
				_, _, _ = syscall.SyscallN(obj.vtbl.close, ptr)
			}
			if obj.vtbl.release != 0 {
				_, _, _ = syscall.SyscallN(obj.vtbl.release, ptr)
			}
		}
	}
	ch.Release()
}

// Manager owns the single native WebView2 desktop window.
// When closed, the WebView2 instance is completely destroyed (0 MB RAM overhead in games)
// and recreated on demand in ~150 ms on the next tray click or Kordon.exe launch.
type Manager struct {
	Title      string
	URL        string
	DataPath   string
	OnFallback func()

	mu         sync.Mutex
	activeHwnd atomic.Uintptr
	opening    bool
	windowDone chan struct{}
	closing    atomic.Bool
}

// Show displays the desktop window, restoring it if already open, or launching a new WebView2 thread.
func (m *Manager) Show() {
	if m == nil || m.closing.Load() {
		return
	}
	if hwnd := m.activeHwnd.Load(); hwnd != 0 {
		if r, _, _ := procIsWindow.Call(hwnd); r != 0 {
			if ic, _, _ := procIsIconic.Call(hwnd); ic != 0 {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
			} else {
				_, _, _ = procShowWindow.Call(hwnd, swShow)
			}
			_, _, _ = procSetForegroundWindow.Call(hwnd)
			return
		}
		m.activeHwnd.Store(0)
	}

	m.mu.Lock()
	if m.opening {
		m.mu.Unlock()
		return
	}
	m.opening = true
	done := make(chan struct{})
	m.windowDone = done
	m.mu.Unlock()

	go m.runWindow(done)
}

// Close closes any active desktop window immediately (used during full application exit).
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closing.Store(true)
	if hwnd := m.activeHwnd.Load(); hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}

// CloseAndWait posts WM_CLOSE and waits up to timeout for WebView2 teardown to release dataDir locks.
func (m *Manager) CloseAndWait(timeout time.Duration) {
	if m == nil {
		return
	}
	m.Close()
	m.mu.Lock()
	done := m.windowDone
	m.mu.Unlock()
	if done == nil || timeout <= 0 {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (m *Manager) runWindow(done chan struct{}) {
	defer func() {
		m.mu.Lock()
		if m.windowDone == done {
			m.windowDone = nil
		}
		m.opening = false
		m.mu.Unlock()
		close(done)
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	clearOpening := func() {
		m.mu.Lock()
		m.opening = false
		m.mu.Unlock()
	}

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	if m.DataPath != "" {
		_ = os.MkdirAll(m.DataPath, 0o755)
	}

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString(windowClassName)

	registerOnce.Do(func() {
		wndProcPtr = syscall.NewCallback(mainWndProc)
		icon, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, 0, 0, lrDefaultSize|lrShared)
		brush, _, _ := procCreateSolidBrush.Call(bgColorRef)
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   wndProcPtr,
			hInstance:     hInst,
			hIcon:         icon,
			hIconSm:       icon,
			hbrBackground: brush,
			lpszClassName: className,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})

	dpi := 96
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 {
			dpi = int(d)
		}
	}
	scale := func(px int) int { return (px * dpi) / 96 }
	w := scale(defaultWidth)
	h := scale(defaultHeight)
	scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	posX := (int(scrW) - w) / 2
	posY := (int(scrH) - h) / 2
	if posX < 0 {
		posX = 40
	}
	if posY < 0 {
		posY = 40
	}

	title := m.Title
	if title == "" {
		title = "Kordon"
	}
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsAppStyle,
		uintptr(posX),
		uintptr(posY),
		uintptr(w),
		uintptr(h),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		log.Printf("[desktop] не удалось создать окно: %v — открываем в браузере", err)
		clearOpening()
		m.fallback()
		return
	}

	// Apply seamless dark titlebar & matte graphite caption/border before revealing the window.
	if procDwmSetWindowAttr.Find() == nil {
		dark := int32(1)
		caption := uint32(bgColorRef)
		border := uint32(borderColorRef)
		_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
		_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaCaptionColor, uintptr(unsafe.Pointer(&caption)), unsafe.Sizeof(caption))
		_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaBorderColor, uintptr(unsafe.Pointer(&border)), unsafe.Sizeof(border))
	}

	// Ensure Kordon's private WebView2 instance ALWAYS connects directly to 127.0.0.1
	// and never routes local UI requests through a Windows system VPN/HTTP proxy (prevents HTTP 400).
	ensureWebView2DirectLoopback()

	chromium := edge.NewChromium()
	chromium.DataPath = m.DataPath
	chromium.SetPermission(edge.CoreWebView2PermissionKindClipboardRead, edge.CoreWebView2PermissionStateAllow)

	st := &windowState{
		minTrackX: int32(scale(minWidth)),
		minTrackY: int32(scale(minHeight)),
	}
	setWindowState(hwnd, st)
	m.activeHwnd.Store(hwnd)
	defer func() {
		m.activeHwnd.Store(0)
		setWindowState(hwnd, nil)
		clearOpening()
	}()
	if m.closing.Load() {
		_, _, _ = procDestroyWindow.Call(hwnd)
		return
	}

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	_, _, _ = procSetFocus.Call(hwnd)

	st.embedding.Store(true)
	embedOK := chromium.Embed(hwnd)
	st.embedding.Store(false)
	if !embedOK {
		log.Printf("[desktop] WebView2 Runtime недоступен — открываем Kordon в браузере")
		st.chromium = nil
		_, _, _ = procDestroyWindow.Call(hwnd)
		if !m.closing.Load() && !st.closeDeferred.Load() {
			m.fallback()
		}
		return
	}
	// User or shutdown might have requested close while WebView2 was still initializing.
	if st.closeDeferred.Load() || m.closing.Load() {
		closeWebViewController(chromium)
		if r, _, _ := procIsWindow.Call(hwnd); r != 0 {
			_, _, _ = procDestroyWindow.Call(hwnd)
		}
		return
	}
	if r, _, _ := procIsWindow.Call(hwnd); r == 0 {
		closeWebViewController(chromium)
		return
	}
	st.chromium = chromium

	if ctrl := chromium.GetController(); ctrl != nil {
		if c2 := ctrl.GetICoreWebView2Controller2(); c2 != nil {
			_ = c2.PutDefaultBackgroundColor(edge.COREWEBVIEW2_COLOR{A: 255, R: 30, G: 30, B: 33})
		}
	}
	if settings, serr := chromium.GetSettings(); serr == nil && settings != nil {
		_ = settings.PutAreDefaultContextMenusEnabled(false)
		_ = settings.PutAreDevToolsEnabled(false)
		_ = settings.PutIsStatusBarEnabled(false)
		_ = settings.PutIsZoomControlEnabled(false)
		_ = settings.PutIsBuiltInErrorPageEnabled(false)
		_ = settings.PutAreBrowserAcceleratorKeysEnabled(false)
		_ = settings.PutIsPinchZoomEnabled(false)
		_ = settings.PutIsSwipeNavigationEnabled(false)
	}

	chromium.Resize()
	chromium.Navigate(m.URL)
	clearOpening()

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 || msg.message == wmQuit {
			return
		}
		if root, _, _ := procGetAncestor.Call(msg.hwnd, gaRoot); root != 0 {
			if handled, _, _ := procIsDialogMessageW.Call(root, uintptr(unsafe.Pointer(&msg))); handled != 0 {
				continue
			}
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func ensureWebView2DirectLoopback() {
	const envKey = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"
	const flag = "--no-proxy-server"
	cur := strings.TrimSpace(os.Getenv(envKey))
	if strings.Contains(cur, flag) {
		return
	}
	if cur == "" {
		_ = os.Setenv(envKey, flag)
	} else {
		_ = os.Setenv(envKey, cur+" "+flag)
	}
}

func (m *Manager) fallback() {
	if m.OnFallback != nil {
		go m.OnFallback()
	}
}
