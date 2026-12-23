//go:build windows

package coexist

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	fileAttributeReparsePoint     = 0x0400
	invalidFileAttributes         = 0xFFFFFFFF
	processQueryLimitedInfo       = 0x1000
	stillActiveExitCode           = 259
	moveFileReplaceExisting       = 0x1
	moveFileWriteThrough          = 0x8
	windowsEpochDiffSeconds int64 = 11644473600
)

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetFileAttributesW       = modKernel32.NewProc("GetFileAttributesW")
	procMoveFileExW              = modKernel32.NewProc("MoveFileExW")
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
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return true // fail closed
	}
	r1, _, _ := procGetFileAttributesW.Call(uintptr(unsafe.Pointer(p)))
	attrs := uint32(r1)
	if attrs == invalidFileAttributes {
		return false
	}
	return attrs&fileAttributeReparsePoint != 0
}

func atomicWriteFile(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), time.Now().UnixNano())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	srcPtr, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	dstPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	r1, _, lastErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(srcPtr)),
		uintptr(unsafe.Pointer(dstPtr)),
		uintptr(moveFileReplaceExisting|moveFileWriteThrough),
	)
	if r1 == 0 {
		_ = os.Remove(tmp)
		return fmt.Errorf("MoveFileExW %s -> %s: %w", tmp, path, lastErr)
	}
	return nil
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

		// Reject reused PIDs whose process started noticeably after the marker was written.
		var creation, exit, kernel, user syscall.Filetime
		if r1, _, _ := procGetProcessTimes.Call(
			h,
			uintptr(unsafe.Pointer(&creation)),
			uintptr(unsafe.Pointer(&exit)),
			uintptr(unsafe.Pointer(&kernel)),
			uintptr(unsafe.Pointer(&user)),
		); r1 != 0 {
			ft100ns := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
			createdUnix := int64(ft100ns/10_000_000) - windowsEpochDiffSeconds
			if createdUnix > updatedAt+120 {
				return false
			}
		}
		return true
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
