//go:build windows

package engine

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	th32csSnapProcess              = 0x00000002
	processQueryLimitedInformation = 0x1000
	processTerminate               = 0x0001
	processSynchronize             = 0x00100000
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
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImgNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procTerminateProcess         = modKernel32.NewProc("TerminateProcess")
	procWaitForSingleObject      = modKernel32.NewProc("WaitForSingleObject")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

func canonicalWinPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs)
}

// CleanupOrphanedWinws terminates ONLY winws2.exe processes whose canonical executable path
// matches destDir\bin\winws2.exe, waiting deterministically for exit.
func CleanupOrphanedWinws(destDir string) bool {
	return cleanupOrphanedWinws(destDir)
}

func cleanupOrphanedWinws(destDir string) bool {
	targetExe := canonicalWinPath(filepath.Join(destDir, "bin", "winws2.exe"))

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
			// Query path with minimal rights BEFORE opening for termination.
			qh, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pe.th32ProcessID))
			matched := false
			if qh != 0 {
				var buf [1024]uint16
				sz := uint32(len(buf))
				ok, _, _ := procQueryFullProcessImgNameW.Call(qh, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
				_, _, _ = procCloseHandle.Call(qh)
				if ok != 0 {
					imgPath := canonicalWinPath(syscall.UTF16ToString(buf[:sz]))
					matched = strings.EqualFold(imgPath, targetExe)
				}
			}
			if matched {
				th, _, _ := procOpenProcess.Call(processSynchronize|processTerminate, 0, uintptr(pe.th32ProcessID))
				if th != 0 {
					termOK, _, _ := procTerminateProcess.Call(th, 1)
					if termOK != 0 {
						_, _, _ = procWaitForSingleObject.Call(th, 1500)
						killed = true
					}
					_, _, _ = procCloseHandle.Call(th)
				}
			}
		}
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	}
	return killed
}
