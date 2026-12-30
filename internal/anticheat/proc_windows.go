//go:build windows

package anticheat

import (
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	scManagerConnect   = 0x0001
	serviceQueryStatus = 0x0004
	serviceRunning     = 4
)

var (
	advapi32DLL          = windows.NewLazySystemDLL("advapi32.dll")
	procOpenSCManagerW   = advapi32DLL.NewProc("OpenSCManagerW")
	procOpenServiceW     = advapi32DLL.NewProc("OpenServiceW")
	procQueryServiceStat = advapi32DLL.NewProc("QueryServiceStatus")
	procCloseServiceHdl  = advapi32DLL.NewProc("CloseServiceHandle")

	listProcessesFn = listProcessNamesLowerOS
)

type winServiceStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
}

func hideWindowCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

// detectConflictingServicesPlatform queries the Windows SCM directly via advapi32.dll
// with ZERO sc.exe subprocess spawns (no CPU/DPC stutter during competitive gaming).
func detectConflictingServicesPlatform(candidates []string) []string {
	scm, _, _ := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return nil
	}
	defer procCloseServiceHdl.Call(scm)

	var found []string
	for _, svc := range candidates {
		namePtr, err := syscall.UTF16PtrFromString(svc)
		if err != nil {
			continue
		}
		h, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), serviceQueryStatus)
		if h == 0 {
			continue
		}
		var st winServiceStatus
		r1, _, _ := procQueryServiceStat.Call(h, uintptr(unsafe.Pointer(&st)))
		_, _, _ = procCloseServiceHdl.Call(h)
		if r1 != 0 && st.currentState == serviceRunning {
			found = append(found, svc)
		}
	}
	return found
}

func listProcessNamesLower() (map[string]struct{}, error) {
	return listProcessesFn()
}

// listProcessNamesLowerOS returns a set of all currently running lowercase process exe names
// using native Win32 CreateToolhelp32Snapshot — ZERO child process spawns (no tasklist.exe).
// Returns an error on snapshot failure so Guard fails safe and NEVER resumes past an active anti-cheat.
func listProcessNamesLowerOS() (map[string]struct{}, error) {
	res := make(map[string]struct{}, 128)
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return nil, err
	}
	for {
		name := strings.ToLower(syscall.UTF16ToString(entry.ExeFile[:]))
		if name != "" {
			res[name] = struct{}{}
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return res, nil
}
