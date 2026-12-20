//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	errAlreadyExists syscall.Errno = 183
	wmAppRaiseMsg    uintptr       = 0x8002
)

var (
	k32Mutex         = syscall.NewLazyDLL("kernel32.dll")
	u32Instance      = syscall.NewLazyDLL("user32.dll")
	procCreateMutexW = k32Mutex.NewProc("CreateMutexW")
	procFindWindowW  = u32Instance.NewProc("FindWindowW")
	procPostMsgW     = u32Instance.NewProc("PostMessageW")
)

// notifyExistingInstance asks an already-running Kordon process to raise its desktop window.
func notifyExistingInstance() bool {
	cls, err := syscall.UTF16PtrFromString("KordonTrayWindowClass")
	if err != nil {
		return false
	}
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
	if hwnd == 0 {
		return false
	}
	r, _, _ := procPostMsgW.Call(hwnd, wmAppRaiseMsg, 0, 0)
	return r != 0
}

// acquireSingleInstance creates a system-wide Windows named mutex so two Kordon instances
// can never collide on ports :53 / :10809 or open competing WinDivert handles.
// Returns (releaseFunc, true) on success, or (nil, false) if another Kordon is already running.
func acquireSingleInstance() (func(), bool) {
	name, err := syscall.UTF16PtrFromString(`Global\KordonL3BypassSingleInstance`)
	if err != nil {
		return func() {}, true
	}
	h, _, lastErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return func() {}, true
	}
	if lastErr == errAlreadyExists {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return nil, false
	}
	handle := syscall.Handle(h)
	return func() {
		_ = syscall.CloseHandle(handle)
	}, true
}
