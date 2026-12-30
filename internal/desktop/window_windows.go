//go:build windows

package desktop

import (
	"log"
	"net/url"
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
	"golang.org/x/sys/windows"

	"kordon/internal/winsys"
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

	waInactive    = 0
	sizeMinimized = 1

	imageIcon     = 1
	lrDefaultSize = 0x00000040
	lrShared      = 0x00008000

	smCxScreen = 0
	smCyScreen = 1

	spiGetWorkArea = 0x0030

	exitCodeWebViewUnavailable = 3
	uiTokenEnvName             = "KORDON_UI_TOKEN"

	dwmwaUseImmersiveDarkMode = 20
	dwmwaBorderColor          = 34
	dwmwaCaptionColor         = 35

	// Fluent 2 dark titlebar #171719 & border #323237 in Win32 COLORREF (0x00BBGGRR)
	bgColorRef     = 0x00191717
	borderColorRef = 0x00373232

	coinitApartmentThreaded = 0x2
	gaRoot                  = 2

	defaultWidth  = 780
	defaultHeight = 586
	minWidth      = 680
	minHeight     = 480

	synchronizeAccess = 0x00100000
	waitInfinite      = 0xFFFFFFFF
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	ole32    = windows.NewLazySystemDLL("ole32.dll")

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
	procAdjustWindowRectExForDpi = user32.NewProc("AdjustWindowRectExForDpi")
	procAdjustWindowRectEx       = user32.NewProc("AdjustWindowRectEx")
	procSystemParametersInfoW    = user32.NewProc("SystemParametersInfoW")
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
	_               [2]uintptr // slots 0..1: QueryInterface, AddRef
	release         uintptr    // slot 2
	_               [21]uintptr // slots 3..23
	close           uintptr    // slot 24: ICoreWebView2Controller::Close
	getCoreWebView2 uintptr    // slot 25: ICoreWebView2Controller::get_CoreWebView2
}

type controllerObj struct {
	vtbl *controllerVtbl
}

type webview2Vtbl struct {
	_                     [7]uintptr // slots 0..6: IUnknown + GetSettings..NavigateToString
	addNavigationStarting uintptr    // slot 7
	_                     [36]uintptr // slots 8..43
	addNewWindowRequested uintptr    // slot 44
}

type webview2Obj struct {
	vtbl *webview2Vtbl
}

type navStartingArgsVtbl struct {
	_         [3]uintptr // IUnknown
	getURI    uintptr    // slot 3
	_         [4]uintptr // slots 4..7
	putCancel uintptr    // slot 8
}

type navStartingArgsObj struct {
	vtbl *navStartingArgsVtbl
}

type newWindowArgsVtbl struct {
	_          [6]uintptr // IUnknown + get_Uri + put_NewWindow + get_NewWindow
	putHandled uintptr    // slot 6
}

type newWindowArgsObj struct {
	vtbl *newWindowArgsVtbl
}

type comEventHandlerVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	invoke         uintptr
}

type comEventHandler struct {
	vtbl        *comEventHandlerVtbl
	expectedIID windows.GUID
}

var (
	iidIUnknown = windows.GUID{
		Data1: 0x00000000, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
	iidNavigationStartingEventHandler = windows.GUID{
		Data1: 0x9ADBE429, Data2: 0xF36D, Data3: 0x432B,
		Data4: [8]byte{0x9D, 0xDC, 0xF8, 0x88, 0x1F, 0xBD, 0x76, 0xE3},
	}
	iidNewWindowRequestedEventHandler = windows.GUID{
		Data1: 0xD4C185FE, Data2: 0xC81C, Data3: 0x4989,
		Data4: [8]byte{0x97, 0xAF, 0x2D, 0x3F, 0xA7, 0xAB, 0x56, 0x51},
	}

	guardHandlersOnce sync.Once
	navStartVtbl      comEventHandlerVtbl
	newWinVtbl        comEventHandlerVtbl
	navGuardOriginMu  sync.RWMutex
	navGuardOrigin    string
)

func ptrFromUintptr(addr uintptr) unsafe.Pointer {
	var p unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&p)) = addr
	return p
}

func guardQI(this, refiid, object uintptr) uintptr {
	if object == 0 {
		return 0x80004003 // E_POINTER
	}
	*(*uintptr)(ptrFromUintptr(object)) = 0
	if this == 0 || refiid == 0 {
		return 0x80004002 // E_NOINTERFACE
	}
	iid := *(*windows.GUID)(ptrFromUintptr(refiid))
	h := (*comEventHandler)(ptrFromUintptr(this))
	if iid == iidIUnknown || iid == h.expectedIID {
		*(*uintptr)(ptrFromUintptr(object)) = this
		return 0 // S_OK
	}
	return 0x80004002 // E_NOINTERFACE
}
func guardAddRef(_ uintptr) uintptr  { return 1 }
func guardRelease(_ uintptr) uintptr { return 1 }

func guardNavStartingInvoke(_, _, argsPtr uintptr) uintptr {
	if argsPtr == 0 {
		return 0
	}
	args := (*navStartingArgsObj)(ptrFromUintptr(argsPtr))
	if args == nil || args.vtbl == nil || args.vtbl.getURI == 0 || args.vtbl.putCancel == 0 {
		return 0
	}
	var uriPtr *uint16
	hr, _, _ := syscall.SyscallN(args.vtbl.getURI, argsPtr, uintptr(unsafe.Pointer(&uriPtr)))
	if hr != 0 || uriPtr == nil {
		return 0
	}
	uri := windows.UTF16PtrToString(uriPtr)
	windows.CoTaskMemFree(unsafe.Pointer(uriPtr))
	navGuardOriginMu.RLock()
	allowed := navGuardOrigin
	navGuardOriginMu.RUnlock()
	if allowed != "" && uri != "about:blank" && !IsSameLoopbackOrigin(uri, allowed) {
		log.Printf("[desktop] заблокирован переход WebView2 на внешний origin: %q", uri)
		_, _, _ = syscall.SyscallN(args.vtbl.putCancel, argsPtr, 1)
	}
	return 0
}

func guardNewWindowInvoke(_, _, argsPtr uintptr) uintptr {
	if argsPtr == 0 {
		return 0
	}
	args := (*newWindowArgsObj)(ptrFromUintptr(argsPtr))
	if args != nil && args.vtbl != nil && args.vtbl.putHandled != 0 {
		_, _, _ = syscall.SyscallN(args.vtbl.putHandled, argsPtr, 1)
	}
	return 0
}

func attachNavigationGuards(ctrl *edge.ICoreWebView2Controller, allowedOrigin string, pinner *runtime.Pinner) []*comEventHandler {
	if ctrl == nil {
		return nil
	}
	obj := (*controllerObj)(unsafe.Pointer(ctrl))
	if obj == nil || obj.vtbl == nil || obj.vtbl.getCoreWebView2 == 0 {
		return nil
	}
	var wvPtr uintptr
	hr, _, _ := syscall.SyscallN(obj.vtbl.getCoreWebView2, uintptr(unsafe.Pointer(ctrl)), uintptr(unsafe.Pointer(&wvPtr)))
	if hr != 0 || wvPtr == 0 {
		return nil
	}
	defer releaseCOM(ptrFromUintptr(wvPtr))
	wv := (*webview2Obj)(ptrFromUintptr(wvPtr))
	if wv == nil || wv.vtbl == nil {
		return nil
	}

	navGuardOriginMu.Lock()
	navGuardOrigin = allowedOrigin
	navGuardOriginMu.Unlock()

	guardHandlersOnce.Do(func() {
		qi := syscall.NewCallback(guardQI)
		ar := syscall.NewCallback(guardAddRef)
		rel := syscall.NewCallback(guardRelease)
		navStartVtbl = comEventHandlerVtbl{
			queryInterface: qi,
			addRef:         ar,
			release:        rel,
			invoke:         syscall.NewCallback(guardNavStartingInvoke),
		}
		newWinVtbl = comEventHandlerVtbl{
			queryInterface: qi,
			addRef:         ar,
			release:        rel,
			invoke:         syscall.NewCallback(guardNewWindowInvoke),
		}
	})

	navHandler := &comEventHandler{vtbl: &navStartVtbl, expectedIID: iidNavigationStartingEventHandler}
	winHandler := &comEventHandler{vtbl: &newWinVtbl, expectedIID: iidNewWindowRequestedEventHandler}
	pinner.Pin(navHandler)
	pinner.Pin(winHandler)

	var tok1, tok2 uint64
	if wv.vtbl.addNavigationStarting != 0 {
		_, _, _ = syscall.SyscallN(wv.vtbl.addNavigationStarting, wvPtr, uintptr(unsafe.Pointer(navHandler)), uintptr(unsafe.Pointer(&tok1)))
	}
	if wv.vtbl.addNewWindowRequested != 0 {
		_, _, _ = syscall.SyscallN(wv.vtbl.addNewWindowRequested, wvPtr, uintptr(unsafe.Pointer(winHandler)), uintptr(unsafe.Pointer(&tok2)))
	}
	return []*comEventHandler{navHandler, winHandler}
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
	pinner        runtime.Pinner
	guardRefs     []*comEventHandler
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
		if wParam != sizeMinimized && st != nil && st.chromium != nil {
			_ = st.chromium.Show()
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
		if st != nil {
			st.pinner.Unpin()
			st.guardRefs = nil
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
	AuthToken  string
	DataPath   string
	OnFallback func()

	mu                 sync.Mutex
	childCmd           *exec.Cmd
	childPID           uint32
	childStdin         *os.File
	childJob           windows.Handle
	childDone          chan struct{}
	opening            bool
	closing            atomic.Bool
	webviewUnavailable atomic.Bool
}

func assignChildKillOnCloseJob(pid uint32) windows.Handle {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil || job == 0 {
		return 0
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil || proc == 0 {
		_ = windows.CloseHandle(job)
		return 0
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return 0
	}
	return job
}

// Show displays the isolated WebView2 desktop window, restoring it if already open, or spawning a fresh child process.
func (m *Manager) Show() {
	if m == nil || m.closing.Load() {
		return
	}
	if m.webviewUnavailable.Load() {
		m.fallback()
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
	rPipe, wPipe, perr := os.Pipe()
	if perr != nil {
		log.Printf("[desktop] не удалось создать канал жизни окна WebView2: %v — открываем в браузере", perr)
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
	// Pass session token strictly via environment variable (never CLI args).
	cmd := exec.Command(exe,
		"-ui-window",
		"-ui-url", m.URL,
		"-ui-data", m.DataPath,
		"-ui-title", title,
		"-ui-parent-pid", strconv.Itoa(os.Getpid()),
	)
	cmd.Stdin = rPipe
	if tok := strings.TrimSpace(m.AuthToken); tok != "" {
		env := make([]string, 0, len(os.Environ())+1)
		prefix := uiTokenEnvName + "="
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(kv), prefix) {
				env = append(env, kv)
			}
		}
		env = append(env, uiTokenEnvName+"="+tok)
		cmd.Env = env
	}
	if err := cmd.Start(); err != nil {
		_ = rPipe.Close()
		_ = wPipe.Close()
		log.Printf("[desktop] не удалось запустить изолированное окно WebView2: %v — открываем в браузере", err)
		m.mu.Lock()
		m.opening = false
		m.mu.Unlock()
		m.fallback()
		return
	}
	_ = rPipe.Close()

	pid := uint32(cmd.Process.Pid)
	job := assignChildKillOnCloseJob(pid)
	done := make(chan struct{})

	m.mu.Lock()
	if m.closing.Load() {
		m.opening = false
		m.mu.Unlock()
		_ = wPipe.Close()
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		_ = cmd.Process.Kill()
		go func() { _ = cmd.Wait(); close(done) }()
		return
	}
	m.childCmd = cmd
	m.childPID = pid
	m.childStdin = wPipe
	m.childJob = job
	m.childDone = done
	m.opening = false
	m.mu.Unlock()

	_, _, _ = procAllowSetForegroundWindow.Call(uintptr(pid))

	go func() {
		werr := cmd.Wait()
		m.mu.Lock()
		if m.childDone == done {
			m.childCmd = nil
			m.childPID = 0
			if m.childStdin != nil {
				_ = m.childStdin.Close()
				m.childStdin = nil
			}
			if m.childJob != 0 {
				_ = windows.CloseHandle(m.childJob)
				m.childJob = 0
			}
			m.childDone = nil
		}
		m.mu.Unlock()
		close(done)
		if werr != nil && !m.closing.Load() {
			if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == exitCodeWebViewUnavailable {
				m.webviewUnavailable.Store(true)
			}
			log.Printf("[desktop] окно WebView2 завершилось с ошибкой (%v) — открываем Kordon в браузере (защита и DNS не затронуты)", werr)
			m.fallback()
		}
	}()
}

// Close closes the stdin EOF signal pipe and posts WM_CLOSE to the WebView2 child window immediately.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.closing.Store(true)
	m.mu.Lock()
	pid := m.childPID
	stdin := m.childStdin
	m.childStdin = nil
	m.mu.Unlock()
	if stdin != nil {
		_ = stdin.Close()
	}
	if pid != 0 {
		if hwnd := findWindowByPID(pid); hwnd != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
	}
}

// CloseAndWait closes the child cleanly within timeout, terminating it (and its Job Object) if unresponsive.
func (m *Manager) CloseAndWait(timeout time.Duration) {
	if m == nil {
		return
	}
	m.Close()
	m.mu.Lock()
	done := m.childDone
	cmd := m.childCmd
	job := m.childJob
	m.childJob = 0
	m.mu.Unlock()
	if done == nil || timeout <= 0 {
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		if job != 0 {
			_ = windows.CloseHandle(job)
			job = 0
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	if job != 0 {
		_ = windows.CloseHandle(job)
	}
}

func buildBootstrapNavigateURL(baseURL, token string) string {
	if token == "" {
		return baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	if u.Path == "" {
		u.Path = "/"
	}
	q := u.Query()
	q.Set("kordon_token", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// RunWindowProcess runs the isolated WebView2 desktop window inside a child Kordon.exe process.
// It hardens DLL search order, reads/clears the session token from env, validates rawURL strictly
// as plain HTTP loopback, and exits if parent terminates (stdin EOF pipe or parent PID handle).
func RunWindowProcess(title, rawURL, dataPath string, parentPID int) int {
	_ = winsys.EnableHardenedDLLSearch()

	token := strings.TrimSpace(os.Getenv(uiTokenEnvName))
	_ = os.Unsetenv(uiTokenEnvName)

	if !IsAllowedLoopbackUIURL(rawURL) {
		log.Printf("[desktop] отклонён недопустимый URL окна UI: %q", rawURL)
		return 2
	}
	var activeHwnd atomic.Uintptr
	closeAndExit := func() {
		if hwnd := activeHwnd.Load(); hwnd != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		}
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}
	if parentPID > 0 {
		go func() {
			h, _, _ := procOpenProcess.Call(synchronizeAccess, 0, uintptr(uint32(parentPID)))
			if h == 0 {
				closeAndExit()
				return
			}
			defer procCloseHandle.Call(h)
			_, _, _ = procWaitForSingleObject.Call(h, waitInfinite)
			closeAndExit()
		}()
		// Also monitor stdin pipe EOF so parent death always closes the UI even if PID wait fails.
		go func() {
			if ft, err := windows.GetFileType(windows.Handle(os.Stdin.Fd())); err != nil || ft != windows.FILE_TYPE_PIPE {
				return
			}
			var b [1]byte
			for {
				_, err := os.Stdin.Read(b[:])
				if err != nil {
					closeAndExit()
					return
				}
			}
		}()
	}
	navURL := buildBootstrapNavigateURL(rawURL, token)
	return runWindowDirect(title, rawURL, navURL, dataPath, &activeHwnd)
}

func runWindowDirect(title, allowedOriginURL, navURL, dataPath string, activeHwnd *atomic.Uintptr) int {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	if dataPath != "" {
		if err := winsys.CheckNoReparseComponents(dataPath); err != nil {
			log.Printf("[desktop] небезопасный путь данных WebView2 %q: %v", dataPath, err)
			return exitCodeWebViewUnavailable
		}
		_ = os.MkdirAll(dataPath, 0o700)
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
	// Account for DPI-scaled non-client frame and clamp strictly inside the monitor work area.
	rc := winRect{right: int32(scale(defaultWidth)), bottom: int32(scale(defaultHeight))}
	if procAdjustWindowRectExForDpi.Find() == nil {
		_, _, _ = procAdjustWindowRectExForDpi.Call(uintptr(unsafe.Pointer(&rc)), wsAppStyle, 0, 0, uintptr(dpi))
	} else {
		_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), wsAppStyle, 0, 0)
	}
	w := int(rc.right - rc.left)
	h := int(rc.bottom - rc.top)

	var wa winRect
	if procSystemParametersInfoW.Find() == nil {
		_, _, _ = procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0)
	}
	workW := int(wa.right - wa.left)
	workH := int(wa.bottom - wa.top)
	if workW <= 0 || workH <= 0 {
		scrW, _, _ := procGetSystemMetrics.Call(smCxScreen)
		scrH, _, _ := procGetSystemMetrics.Call(smCyScreen)
		wa = winRect{left: 0, top: 0, right: int32(scrW), bottom: int32(scrH)}
		workW = int(scrW)
		workH = int(scrH)
	}
	if w > workW-24 && workW > 200 {
		w = workW - 24
	}
	if h > workH-24 && workH > 200 {
		h = workH - 24
	}
	posX := int(wa.left) + (workW-w)/2
	posY := int(wa.top) + (workH-h)/2
	if posX < int(wa.left) {
		posX = int(wa.left)
	}
	if posY < int(wa.top) {
		posY = int(wa.top)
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
		st.pinner.Unpin()
		st.guardRefs = nil
		setWindowState(hwnd, nil)
	}()

	// Keep the window hidden until chromium.Embed(hwnd) succeeds so missing WebView2 never flashes an empty window.
	st.embedding.Store(true)
	embedOK := chromium.Embed(hwnd)
	st.embedding.Store(false)
	if !embedOK {
		log.Printf("[desktop] WebView2 Runtime недоступен")
		st.chromium = nil
		_, _, _ = procDestroyWindow.Call(hwnd)
		return exitCodeWebViewUnavailable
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
		st.guardRefs = attachNavigationGuards(ctrl, allowedOriginURL, &st.pinner)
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

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)
	_ = chromium.Show()
	chromium.Resize()
	chromium.Navigate(navURL)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	_, _, _ = procSetFocus.Call(hwnd)
	chromium.Focus()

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
