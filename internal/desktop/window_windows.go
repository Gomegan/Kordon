//go:build windows

package desktop

import (
	"log"
	"os"
	"os/exec"
	"runtime"
	"strconv"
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

	synchronizeAccess = 0x00100000
	waitInfinite      = 0xFFFFFFFF
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	dwmapi   = syscall.NewLazyDLL("dwmapi.dll")
	ole32    = syscall.NewLazyDLL("ole32.dll")

	procGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procWaitForSingleObject      = kernel32.NewProc("WaitForSingleObject")
	procCloseHandle              = kernel32.NewProc("CloseHandle")
	procRegisterClassExW         = user32.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32.NewProc("CreateWindowExW")
	procDefWindowProcW           = user32.NewProc("DefWindowProcW")
	procDestroyWindow            = user32.NewProc("DestroyWindow")
	procPostQuitMessage          = user32.NewProc("PostQuitMessage")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procGetMessageW              = user32.NewProc("GetMessageW")
	procTranslateMessage         = user32.NewProc("TranslateMessage")
	procDispatchMessageW         = user32.NewProc("DispatchMessageW")
	procShowWindow               = user32.NewProc("ShowWindow")
	procUpdateWindow             = user32.NewProc("UpdateWindow")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procAllowSetForegroundWindow = user32.NewProc("AllowSetForegroundWindow")
	procSetFocus                 = user32.NewProc("SetFocus")
	procSetWindowPos             = user32.NewProc("SetWindowPos")
	procIsWindow                 = user32.NewProc("IsWindow")
	procIsIconic                 = user32.NewProc("IsIconic")
	procEnumWindows              = user32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procGetClassNameW            = user32.NewProc("GetClassNameW")
	procLoadImageW               = user32.NewProc("LoadImageW")
	procGetSystemMetrics         = user32.NewProc("GetSystemMetrics")
	procGetDpiForSystem          = user32.NewProc("GetDpiForSystem")
	procGetAncestor              = user32.NewProc("GetAncestor")
	procIsDialogMessageW         = user32.NewProc("IsDialogMessageW")
	procCreateSolidBrush         = gdi32.NewProc("CreateSolidBrush")
	procDwmSetWindowAttr         = dwmapi.NewProc("DwmSetWindowAttribute")
	procCoInitializeEx           = ole32.NewProc("CoInitializeEx")
	procCoUninitialize           = ole32.NewProc("CoUninitialize")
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

type iUnknownObj struct {
	vtbl *[3]uintptr
}

func releaseCOM(ptr unsafe.Pointer) {
	if ptr == nil {
		return
	}
	obj := (*iUnknownObj)(ptr)
	if obj != nil && obj.vtbl != nil && obj.vtbl[2] != 0 {
		_, _, _ = syscall.SyscallN(obj.vtbl[2], uintptr(ptr))
	}
}

var (
	enumOnce      sync.Once
	enumProcPtr   uintptr
	enumLookupMu  sync.Mutex
	enumTargetPID uint32
	enumFoundHWND uintptr
)

func enumWindowByPIDProc(hwnd, _ uintptr) uintptr {
	var wpid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&wpid)))
	if wpid != enumTargetPID {
		return 1
	}
	var buf [64]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n > 0 && syscall.UTF16ToString(buf[:n]) == windowClassName {
		enumFoundHWND = hwnd
		return 0
	}
	return 1
}

func findWindowByPID(pid uint32) uintptr {
	if pid == 0 {
		return 0
	}
	enumOnce.Do(func() {
		enumProcPtr = syscall.NewCallback(enumWindowByPIDProc)
	})
	enumLookupMu.Lock()
	defer enumLookupMu.Unlock()
	enumTargetPID = pid
	enumFoundHWND = 0
	_, _, _ = procEnumWindows.Call(enumProcPtr, 0)
	return enumFoundHWND
}

// Manager owns the isolated WebView2 desktop window child process.
// Running WebView2 out-of-process ensures go-webview2's internal log.Fatalf on async COM failures
// can NEVER terminate the Kordon DNS daemon or leave 127.0.0.1 stuck in Windows DNS settings.
// When closed, the child process exits completely (0 MB RAM and 0 leaked COM handles).
type Manager struct {
	Title      string
	URL        string
	DataPath   string
	OnFallback func()

	mu        sync.Mutex
	childCmd  *exec.Cmd
	childPID  uint32
	childDone chan struct{}
	opening   bool
	closing   atomic.Bool
}

// Show displays the isolated WebView2 desktop window, restoring it if already open, or spawning a fresh child process.
func (m *Manager) Show() {
	if m == nil || m.closing.Load() {
		return
	}
	m.mu.Lock()
	if m.opening {
		m.mu.Unlock()
		return
	}
	if m.childPID != 0 && m.childDone != nil {
		pid := m.childPID
		m.mu.Unlock()
		if hwnd := findWindowByPID(pid); hwnd != 0 {
			if ic, _, _ := procIsIconic.Call(hwnd); ic != 0 {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
			} else {
				_, _, _ = procShowWindow.Call(hwnd, swShow)
			}
			_, _, _ = procAllowSetForegroundWindow.Call(uintptr(pid))
			_, _, _ = procSetForegroundWindow.Call(hwnd)
		}
		return
	}
	m.opening = true
	m.mu.Unlock()

	if !IsAllowedLoopbackUIURL(m.URL) {
		log.Printf("[desktop] отклонён небезопасный URL для окна WebView2: %q — открываем в браузере", m.URL)
		m.mu.Lock()
		m.opening = false
		m.mu.Unlock()
		m.fallback()
		return
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		log.Printf("[desktop] не удалось определить путь Kordon.exe для окна UI: %v — открываем в браузере", err)
		m.mu.Lock()
		m.opening = false
		m.mu.Unlock()
		m.fallback()
		return
	}
	title := m.Title
	if title == "" {
		title = "Kordon"
	}
	// Do NOT set HideWindow=true in SysProcAttr so the child GUI window displays normally.
	cmd := exec.Command(exe,
		"-ui-window",
		"-ui-url", m.URL,
		"-ui-data", m.DataPath,
		"-ui-title", title,
		"-ui-parent-pid", strconv.Itoa(os.Getpid()),
	)
	if err := cmd.Start(); err != nil {
		log.Printf("[desktop] не удалось запустить изолированное окно WebView2: %v — открываем в браузере", err)
		m.mu.Lock()
		m.opening = false
		m.mu.Unlock()
		m.fallback()
		return
	}

	pid := uint32(cmd.Process.Pid)
	_, _, _ = procAllowSetForegroundWindow.Call(uintptr(pid))
	done := make(chan struct{})
	m.mu.Lock()
	m.childCmd = cmd
	m.childPID = pid
	m.childDone = done
	m.opening = false
	m.mu.Unlock()

	go func() {
		werr := cmd.Wait()
		m.mu.Lock()
		if m.childDone == done {
			m.childCmd = nil
			m.childPID = 0
			m.childDone = nil
		}
		m.mu.Unlock()
		close(done)
		if werr != nil && !m.closing.Load() {
			log.Printf("[desktop] окно WebView2 завершилось с ошибкой (%v) — открываем Kordon в браузере (защита и DNS не затронуты)", werr)
			m.fallback()
		}
	}()
}

// Close posts WM_CLOSE to the isolated WebView2 child window immediately (used during application exit).
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closing.Store(true)
	m.mu.Lock()
	pid := m.childPID
	m.mu.Unlock()
	if pid != 0 {
		if hwnd := findWindowByPID(pid); hwnd != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
	}
}

// CloseAndWait posts WM_CLOSE and waits up to timeout for the WebView2 child process to exit cleanly,
// killing it if unresponsive so dataDir locks are released.
func (m *Manager) CloseAndWait(timeout time.Duration) {
	if m == nil {
		return
	}
	m.Close()
	m.mu.Lock()
	done := m.childDone
	cmd := m.childCmd
	m.mu.Unlock()
	if done == nil || timeout <= 0 {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// RunWindowProcess runs the isolated WebView2 desktop window inside a child Kordon.exe process.
// It validates rawURL strictly as plain HTTP loopback and self-exits if parentPID terminates.
func RunWindowProcess(title, rawURL, dataPath string, parentPID int) int {
	if !IsAllowedLoopbackUIURL(rawURL) {
		log.Printf("[desktop] отклонён недопустимый URL окна UI: %q", rawURL)
		return 2
	}
	var activeHwnd atomic.Uintptr
	if parentPID > 0 {
		go func() {
			h, _, _ := procOpenProcess.Call(synchronizeAccess, 0, uintptr(uint32(parentPID)))
			if h == 0 {
				return
			}
			defer procCloseHandle.Call(h)
			_, _, _ = procWaitForSingleObject.Call(h, waitInfinite)
			if hwnd := activeHwnd.Load(); hwnd != 0 {
				_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
			time.Sleep(500 * time.Millisecond)
			os.Exit(0)
		}()
	}
	return runWindowDirect(title, rawURL, dataPath, &activeHwnd)
}

func runWindowDirect(title, rawURL, dataPath string, activeHwnd *atomic.Uintptr) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	if dataPath != "" {
		_ = os.MkdirAll(dataPath, 0o755)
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
		log.Printf("[desktop] не удалось создать окно: %v", err)
		return 1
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
	chromium.DataPath = dataPath
	chromium.SetPermission(edge.CoreWebView2PermissionKindClipboardRead, edge.CoreWebView2PermissionStateAllow)

	st := &windowState{
		minTrackX: int32(scale(minWidth)),
		minTrackY: int32(scale(minHeight)),
	}
	setWindowState(hwnd, st)
	if activeHwnd != nil {
		activeHwnd.Store(hwnd)
	}
	defer func() {
		if activeHwnd != nil {
			activeHwnd.Store(0)
		}
		setWindowState(hwnd, nil)
	}()

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	_, _, _ = procSetFocus.Call(hwnd)

	st.embedding.Store(true)
	embedOK := chromium.Embed(hwnd)
	st.embedding.Store(false)
	if !embedOK {
		log.Printf("[desktop] WebView2 Runtime недоступен")
		st.chromium = nil
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 1
	}
	// User or parent process might have requested close while WebView2 was still initializing.
	if st.closeDeferred.Load() {
		closeWebViewController(chromium)
		if r, _, _ := procIsWindow.Call(hwnd); r != 0 {
			_, _, _ = procDestroyWindow.Call(hwnd)
		}
		return 0
	}
	if r, _, _ := procIsWindow.Call(hwnd); r == 0 {
		closeWebViewController(chromium)
		return 0
	}
	st.chromium = chromium

	if ctrl := chromium.GetController(); ctrl != nil {
		if c2 := ctrl.GetICoreWebView2Controller2(); c2 != nil {
			_ = c2.PutDefaultBackgroundColor(edge.COREWEBVIEW2_COLOR{A: 255, R: 30, G: 30, B: 33})
			releaseCOM(unsafe.Pointer(c2))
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
		releaseCOM(unsafe.Pointer(settings))
	}

	chromium.Resize()
	chromium.Navigate(rawURL)

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 || msg.message == wmQuit {
			return 0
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
