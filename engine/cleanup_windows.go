//go:build windows

package engine

import (
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	th32csSnapProcess              = 0x00000002
	processQueryLimitedInformation = 0x1000
	processTerminate               = 0x0001
	maxPathUTF16                   = 260
)

type processEntry32W struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [maxPathUTF16]uint16
}

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImgNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procTerminateProcess         = modKernel32.NewProc("TerminateProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

// cleanupOrphanedWinws terminates ONLY winws2.exe processes whose executable path
// matches destDir\bin\winws2.exe so updates can replace locked engine binaries safely.
func cleanupOrphanedWinws(destDir string) bool {
	targetExe, err := filepath.Abs(filepath.Join(destDir, "bin", "winws2.exe"))
	if err != nil {
		return false
	}

	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == uintptr(syscall.InvalidHandle) || snap == 0 {
		return false
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.dwSize = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	killed := false
	for r != 0 {
		name := syscall.UTF16ToString(pe.szExeFile[:])
		if strings.EqualFold(name, "winws2.exe") {
			h, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processTerminate, 0, uintptr(pe.th32ProcessID))
			if h != 0 {
				var buf [1024]uint16
				sz := uint32(len(buf))
				ok, _, _ := procQueryFullProcessImgNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
				if ok != 0 {
					imgPath := syscall.UTF16ToString(buf[:sz])
					if strings.EqualFold(filepath.Clean(imgPath), filepath.Clean(targetExe)) {
						_, _, _ = procTerminateProcess.Call(h, 1)
						killed = true
					}
				}
				_, _, _ = procCloseHandle.Call(h)
			}
		}
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	}
	if killed {
		time.Sleep(250 * time.Millisecond)
	}
	return killed
}
