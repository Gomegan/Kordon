//go:build windows

package tray

import (
	"log"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmCommand         = 0x0111
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmPowerBroadcast  = 0x0218
	wmAppTray         = 0x8001 // WM_APP + 1
	wmAppRaise        = 0x8002 // WM_APP + 2 (sent by second Kordon.exe instance to raise UI)

	pbtAPMResumeSuspend   = 0x0007
	pbtAPMResumeAutomatic = 0x0012

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	idiShield      = 32518 // Standard Windows Shield icon (no external .ico file needed!)
	idiApplication = 32512

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	cmdOpenUI    = 1001
	cmdStart     = 1002
	cmdStop      = 1003
	cmdSynth     = 1004
	cmdAntiCheat = 1005
	cmdExit      = 1006
)

var (
	user32                      = windows.NewLazySystemDLL("user32.dll")
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	shell32                     = windows.NewLazySystemDLL("shell32.dll")
	procGetModuleHandleW        = kernel32.NewProc("GetModuleHandleW")
	procSetConsoleCtrlHandle = kernel32.NewProc("SetConsoleCtrlHandler")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procDestroyWindow        = user32.NewProc("DestroyWindow")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procLoadIconW            = user32.NewProc("LoadIconW")
	procLoadImageW           = user32.NewProc("LoadImageW")
	procCreatePopupMenu      = user32.NewProc("CreatePopupMenu")
	procAppendMenuW          = user32.NewProc("AppendMenuW")
	procDestroyMenu          = user32.NewProc("DestroyMenu")
	procTrackPopupMenu       = user32.NewProc("TrackPopupMenu")
	procGetCursorPos         = user32.NewProc("GetCursorPos")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procShellNotifyIconW        = shell32.NewProc("Shell_NotifyIconW")
	procChangeWindowMsgFltEx    = user32.NewProc("ChangeWindowMessageFilterEx")
	procRegisterWindowMessageW  = user32.NewProc("RegisterWindowMessageW")
	procShutdownBlockReasonNew  = user32.NewProc("ShutdownBlockReasonCreate")
	procShutdownBlockReasonFree = user32.NewProc("ShutdownBlockReasonDestroy")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type point struct {
	x, y int32
}

type msg struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             syscall.Handle
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            syscall.Handle
	szTip            [128]uint16
}

// Callbacks wires tray menu actions and OS shutdown hooks into Kordon's core.
type Callbacks struct {
	OnOpenUI          func()
	OnStart           func()
	OnStop            func()
	OnSynth           func()
	OnAntiCheat       func()
	OnExit            func()
	OnQueryEndSession func()
	OnSystemShutdown  func()
	OnSystemResume    func()
}

type trayDispatcher struct {
	cb             Callbacks
	cmdCh          chan func()
	stopCh         chan struct{}
	once           sync.Once
	wg             sync.WaitGroup
	lastOpenAt     atomic.Int64 // monotonic ns since monoStart
	monoStart      time.Time
	resumeInFlight atomic.Bool
	lastResumeAt   atomic.Int64 // monotonic ns since monoStart
}

func newTrayDispatcher(cb Callbacks) *trayDispatcher {
	d := &trayDispatcher{
		cb:        cb,
		cmdCh:     make(chan func(), 8),
		stopCh:    make(chan struct{}),
		monoStart: time.Now(),
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			select {
			case <-d.stopCh:
				return
			case fn := <-d.cmdCh:
				if fn != nil {
					fn()
				}
			}
		}
	}()
	return d
}

func (d *trayDispatcher) close() {
	if d == nil {
		return
	}
	d.once.Do(func() { close(d.stopCh) })
}

func (d *trayDispatcher) enqueue(fn func()) {
	if d == nil || fn == nil {
		return
	}
	select {
	case d.cmdCh <- fn:
	default:
		// Drop excess burst clicks rather than spawning unbounded goroutines.
	}
}

func (d *trayDispatcher) enqueueOpenUI() {
	if d == nil || d.cb.OnOpenUI == nil {
		return
	}
	// +1 ensures 0 is strictly reserved as the "never triggered" sentinel even if time.Since rounds to 0.
	now := int64(time.Since(d.monoStart)) + 1
	prev := d.lastOpenAt.Load()
	if prev != 0 && now-prev < int64(500*time.Millisecond) {
		return
	}
	if !d.lastOpenAt.CompareAndSwap(prev, now) {
		return
	}
	d.enqueue(d.cb.OnOpenUI)
}

func (d *trayDispatcher) triggerResume() {
	if d == nil || d.cb.OnSystemResume == nil {
		return
	}
	now := int64(time.Since(d.monoStart)) + 1
	prev := d.lastResumeAt.Load()
	if prev != 0 && now-prev < int64(10*time.Second) {
		return
	}
	if !d.resumeInFlight.CompareAndSwap(false, true) {
		return
	}
	d.lastResumeAt.Store(now)
	go func() {
		defer d.resumeInFlight.Store(false)
		d.cb.OnSystemResume()
	}()
}

var (
	activeCallbacks   Callbacks
	activeDispatcher  atomic.Pointer[trayDispatcher]
	activeHwnd        atomic.Uintptr
	activeNID         notifyIconDataW
	msgTaskbarCreated uint32
	quitRequested     atomic.Bool
)

// RegisterConsoleCloseHandler ensures clean DNS restoration and WinDivert unloading
// even when the user closes the console window via the red X button or logs off Windows.
func RegisterConsoleCloseHandler(onClose func()) {
	cb := syscall.NewCallback(func(ctrlType uint32) uintptr {
		// CTRL_C_EVENT(0), CTRL_BREAK_EVENT(1), CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6)
		if onClose != nil {
			onClose()
		}
		return 0
	})
	_, _, _ = procSetConsoleCtrlHandle.Call(cb, 1)
}

// Quit stops the tray Win32 message loop cleanly from any goroutine via WM_CLOSE -> DestroyWindow.
func Quit() {
	quitRequested.Store(true)
	if h := activeHwnd.Load(); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}
}

// Run starts the native Windows system tray icon and blocks until Quit() or Exit menu click.
// Must run on a locked OS thread (handled internally via runtime.LockOSThread).
func Run(tooltip string, cb Callbacks) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	quitRequested.Store(false)
	activeCallbacks = cb
	disp := newTrayDispatcher(cb)
	activeDispatcher.Store(disp)
	defer func() {
		disp.close()
		activeDispatcher.Store(nil)
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("KordonTrayWindowClass")

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     syscall.Handle(hInst),
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(className)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return err
	}
	winHandle := syscall.Handle(hwnd)
	activeHwnd.Store(hwnd)
	if procChangeWindowMsgFltEx.Find() == nil {
		// Allow second Kordon.exe instance to send wmAppRaise even across integrity levels.
		_, _, _ = procChangeWindowMsgFltEx.Call(hwnd, wmAppRaise, 1, 0) // MSGFLT_ALLOW = 1
	}

	// Prefer the embedded custom Kordon shield icon (resource ID 1); fall back to OS shield.
	hIcon, _, _ := procLoadImageW.Call(hInst, 1, 1, 0, 0, 0x00000040|0x00008000)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, uintptr(idiShield))
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, uintptr(idiApplication))
	}

	tbName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbName)))
	msgTaskbarCreated = uint32(tbMsg)

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = winHandle
	nid.uID = 1
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmAppTray
	nid.hIcon = syscall.Handle(hIcon)
	tip16, _ := syscall.UTF16FromString(tooltip)
	for i := 0; i < len(tip16) && i < len(nid.szTip)-1; i++ {
		nid.szTip[i] = tip16[i]
	}
	activeNID = nid

	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&activeNID)))
	defer func() {
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&activeNID)))
		activeHwnd.Store(0)
	}()

	var m msg
	for {
		r, _, gmErr := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		rc := int32(r)
		if rc == 0 {
			break
		}
		if rc < 0 {
			return gmErr
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func wndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	if msgTaskbarCreated != 0 && message == msgTaskbarCreated {
		// Re-register the tray icon immediately after explorer.exe restarts/crashes.
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&activeNID)))
		return 0
	}
	switch message {
	case wmPowerBroadcast:
		if wParam == pbtAPMResumeAutomatic || wParam == pbtAPMResumeSuspend {
			if d := activeDispatcher.Load(); d != nil {
				d.triggerResume()
			}
		}
		return 1

	case wmAppTray:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDblClk:
			if d := activeDispatcher.Load(); d != nil {
				d.enqueueOpenUI()
			}
		case wmRButtonUp:
			showContextMenu(hwnd)
		}
		return 0

	case wmAppRaise:
		if d := activeDispatcher.Load(); d != nil {
			d.enqueueOpenUI()
		}
		return 0

	case wmCommand:
		d := activeDispatcher.Load()
		switch uint32(wParam & 0xFFFF) {
		case cmdOpenUI:
			if d != nil {
				d.enqueueOpenUI()
			}
		case cmdStart:
			if d != nil && activeCallbacks.OnStart != nil {
				d.enqueue(activeCallbacks.OnStart)
			}
		case cmdStop:
			if d != nil && activeCallbacks.OnStop != nil {
				d.enqueue(activeCallbacks.OnStop)
			}
		case cmdSynth:
			if d != nil && activeCallbacks.OnSynth != nil {
				d.enqueue(activeCallbacks.OnSynth)
			}
		case cmdAntiCheat:
			if d != nil && activeCallbacks.OnAntiCheat != nil {
				d.enqueue(activeCallbacks.OnAntiCheat)
			}
		case cmdExit:
			log.Printf("[tray] выход по меню трея")
			quitRequested.Store(true)
			if d != nil && activeCallbacks.OnExit != nil {
				d.enqueue(activeCallbacks.OnExit)
			}
			_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		}
		return 0

	case wmQueryEndSession:
		if procShutdownBlockReasonNew.Find() == nil {
			reason, _ := syscall.UTF16PtrFromString("Kordon восстанавливает системный DNS...")
			_, _, _ = procShutdownBlockReasonNew.Call(uintptr(hwnd), uintptr(unsafe.Pointer(reason)))
		}
		if activeCallbacks.OnQueryEndSession != nil {
			activeCallbacks.OnQueryEndSession()
		}
		return 1

	case wmEndSession:
		if wParam != 0 {
			log.Printf("[tray] получено WM_ENDSESSION (wParam=%d)", wParam)
			quitRequested.Store(true)
			if procShutdownBlockReasonNew.Find() == nil {
				reason, _ := syscall.UTF16PtrFromString("Kordon восстанавливает системный DNS...")
				_, _, _ = procShutdownBlockReasonNew.Call(uintptr(hwnd), uintptr(unsafe.Pointer(reason)))
			}
			if activeCallbacks.OnSystemShutdown != nil {
				activeCallbacks.OnSystemShutdown()
			} else if activeCallbacks.OnExit != nil {
				activeCallbacks.OnExit()
			}
		}
		if procShutdownBlockReasonFree.Find() == nil {
			_, _, _ = procShutdownBlockReasonFree.Call(uintptr(hwnd))
		}
		if wParam != 0 {
			_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		}
		return 0

	case wmClose:
		log.Printf("[tray] получено WM_CLOSE (internal=%v)", quitRequested.Load())
		_, _, _ = procDestroyWindow.Call(uintptr(hwnd))
		return 0

	case wmDestroy:
		log.Printf("[tray] получено WM_DESTROY (internal=%v)", quitRequested.Load())
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return ret
}

func showContextMenu(hwnd syscall.Handle) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendItem := func(flags uint32, id uintptr, text string) {
		var p uintptr
		if text != "" {
			u16, _ := syscall.UTF16PtrFromString(text)
			p = uintptr(unsafe.Pointer(u16))
		}
		_, _, _ = procAppendMenuW.Call(menu, uintptr(flags), id, p)
	}

	appendItem(mfString, cmdOpenUI, "Открыть Kordon")
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdStart, "Включить защиту")
	appendItem(mfString, cmdStop, "Приостановить")
	appendItem(mfString, cmdSynth, "Подобрать под провайдера")
	appendItem(mfString, cmdAntiCheat, "Пауза для античита")
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdExit, "Выйти из Kordon")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(hwnd))
	_, _, _ = procTrackPopupMenu.Call(
		menu,
		uintptr(tpmRightButton|tpmBottomAlign),
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		uintptr(hwnd),
		0,
	)
	// Per Microsoft KB Q135788, post WM_NULL so the tray menu dismisses cleanly on outside clicks.
	_, _, _ = procPostMessageW.Call(uintptr(hwnd), 0, 0, 0)
}
