//go:build windows

package l3engine

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"kordon/internal/winsys"
)

const (
	createNoWindow    = 0x08000000
	highPriorityClass = 0x00000080
)

var (
	kernel32DLL        = windows.NewLazySystemDLL("kernel32.dll")
	procGetCurrentProc = kernel32DLL.NewProc("GetCurrentProcess")
	procSetPriorityCls = kernel32DLL.NewProc("SetPriorityClass")
)

func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

// configureWinwsProcess launches winws2.exe hidden AND with HIGH_PRIORITY_CLASS
// so heavy CPU load in games (Fortnite, CS2, Apex) NEVER starves packet processing!
func configureWinwsProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow | highPriorityClass,
	}
}

// elevateCurrentProcess raises Kordon's own scheduling priority to HIGH_PRIORITY_CLASS
// so the Handshake-Only Dynamic GameFilter processes the first 3 packets in sub-millisecond time.
func elevateCurrentProcess() {
	h, _, _ := procGetCurrentProc.Call()
	if h != 0 {
		_, _, _ = procSetPriorityCls.Call(h, highPriorityClass)
	}
}

func ensureTCPTimestamps() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("netsh.exe"), "interface", "tcp", "set", "global", "timestamps=enabled")
	hideWindow(cmd)
	_ = cmd.Run()
}

var (
	scExecHook         = defaultRunSC
	unloadDriverHookFn = defaultUnloadWinDivertDriver
)

func defaultRunSC(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("sc.exe"), args...)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// UnloadWinDivertDriver stops and removes WinDivert kernel services with bounded timeouts
// and verifies via `sc query` that no driver remains RUNNING or DELETE_PENDING.
func UnloadWinDivertDriver() error {
	return unloadDriverHookFn()
}

func defaultUnloadWinDivertDriver() error {
	var errs []string
	for _, svc := range []string{"WinDivert", "WinDivert14"} {
		_, _ = scExecHook(3*time.Second, "stop", svc)
		_, _ = scExecHook(3*time.Second, "delete", svc)
		out, qerr := scExecHook(2*time.Second, "query", svc)
		up := strings.ToUpper(out)
		if qerr != nil {
			// ERROR_SERVICE_DOES_NOT_EXIST (1060) means service is completely absent.
			if strings.Contains(up, "1060") || strings.Contains(up, "DOES NOT EXIST") {
				continue
			}
			errs = append(errs, fmt.Sprintf("%s query: %v", svc, qerr))
			continue
		}
		if strings.Contains(up, "STOPPED") && !strings.Contains(up, "RUNNING") && !strings.Contains(up, "STOP_PENDING") {
			continue
		}
		if strings.Contains(up, "RUNNING") || strings.Contains(up, "STOP_PENDING") || strings.Contains(up, "DELETE_PENDING") || strings.Contains(up, "1072") {
			errs = append(errs, fmt.Sprintf("%s остался загруженным: %s", svc, strings.TrimSpace(out)))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("не удалось полностью выгрузить WinDivert: %s", strings.Join(errs, "; "))
	}
	return nil
}
