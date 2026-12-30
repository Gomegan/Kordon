//go:build windows

package main

import (
	"log"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	errAlreadyExists syscall.Errno = 183
	wmAppRaiseMsg    uintptr       = 0x8002
)

var (
	k32Mutex         = windows.NewLazySystemDLL("kernel32.dll")
	u32Instance      = windows.NewLazySystemDLL("user32.dll")
	procCreateMutexW = k32Mutex.NewProc("CreateMutexW")
	procFindWindowW  = u32Instance.NewProc("FindWindowW")
	procPostMsgW     = u32Instance.NewProc("PostMessageW")
	createMutexFn    = defaultCreateGlobalMutex
)

func defaultCreateGlobalMutex(name string) (syscall.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var saPtr uintptr
	if sd, sdErr := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)"); sdErr == nil {
		sa := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
			InheritHandle:      0,
		}
		saPtr = uintptr(unsafe.Pointer(&sa))
	}
	h, _, lastErr := procCreateMutexW.Call(saPtr, 0, uintptr(unsafe.Pointer(namePtr)))
	if h == 0 {
		if lastErr != nil && lastErr != syscall.Errno(0) {
			return 0, lastErr
		}
		return 0, syscall.EINVAL
	}
	if lastErr == errAlreadyExists {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return 0, errAlreadyExists
	}
	return syscall.Handle(h), nil
}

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
// Fails closed on any mutex error (including ERROR_ACCESS_DENIED) so competing daemons cannot start.
func acquireSingleInstance() (func(), bool) {
	h, err := createMutexFn(`Global\KordonL3BypassSingleInstance`)
	if err != nil {
		if err != errAlreadyExists {
			log.Printf("[kordon] не удалось получить системный mutex экземпляра (%v) — запуск отменён (fail-closed)", err)
		}
		return nil, false
	}
	handle := h
	return func() {
		_ = syscall.CloseHandle(handle)
	}, true
}
