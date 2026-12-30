//go:build windows

package coexist

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"kordon/internal/winsys"
)

const (
	processQueryLimitedInfo       = 0x1000
	stillActiveExitCode           = 259
	windowsEpochDiffSeconds int64 = 11644473600
)

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procGetExitCodeProcess       = modKernel32.NewProc("GetExitCodeProcess")
	procQueryFullProcessImgNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes          = modKernel32.NewProc("GetProcessTimes")
)

var allowedAmbiExeNames = map[string]struct{}{
	"rf-vpn-runner.exe": {},
	"ambi.exe":          {},
	"sing-box.exe":      {},
}

func isReparsePoint(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	if err := winsys.CheckNoReparseComponents(path); err != nil {
		return true // fail closed
	}
	return false
}

func atomicWriteFile(path string, data []byte) error {
	return winsys.AtomicWriteDurable(path, data, 0o600)
}

func readFileBoundedNoReparse(path string, maxBytes int64) ([]byte, error) {
	return winsys.ReadFileBoundedNoReparse(path, maxBytes)
}

func verifyAmbiProcess(pid uint32, updatedAt int64) bool {
	if pid == 0 {
		return false
	}
	h, _, lastErr := procOpenProcess.Call(uintptr(processQueryLimitedInfo), 0, uintptr(pid))
	if h != 0 {
		defer syscall.CloseHandle(syscall.Handle(h))

		var exitCode uint32
		if r1, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&exitCode))); r1 == 0 || exitCode != stillActiveExitCode {
			return false
		}

		var nameBuf [512]uint16
		nameLen := uint32(len(nameBuf))
		if r1, _, _ := procQueryFullProcessImgNameW.Call(h, 0, uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen))); r1 == 0 {
			return verifyViaSnapshot(pid)
		}
		fullPath := syscall.UTF16ToString(nameBuf[:nameLen])
		base := strings.ToLower(filepath.Base(fullPath))
		if _, ok := allowedAmbiExeNames[base]; !ok {
			return false
		}

		// Fail closed if process creation time cannot be read; reject reused PIDs started after marker update.
		var creation, exit, kernel, user syscall.Filetime
		if r1, _, _ := procGetProcessTimes.Call(
			h,
			uintptr(unsafe.Pointer(&creation)),
			uintptr(unsafe.Pointer(&exit)),
			uintptr(unsafe.Pointer(&kernel)),
			uintptr(unsafe.Pointer(&user)),
		); r1 == 0 {
			return false
		}
		ft100ns := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
		createdUnix := int64(ft100ns/10_000_000) - windowsEpochDiffSeconds
		return createdUnix <= updatedAt+120
	}

	// Fallback for SYSTEM-owned AmbiService runner when OpenProcess returns ERROR_ACCESS_DENIED.
	if errno, ok := lastErr.(syscall.Errno); ok && errno == syscall.ERROR_ACCESS_DENIED {
		return verifyViaSnapshot(pid)
	}
	return false
}

func verifyViaSnapshot(pid uint32) bool {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return false
	}
	for {
		if entry.ProcessID == pid {
			base := strings.ToLower(syscall.UTF16ToString(entry.ExeFile[:]))
			_, ok := allowedAmbiExeNames[base]
			return ok
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return false
}
