//go:build windows

package l3engine

import (
	"os/exec"
	"syscall"
)

const (
	createNoWindow    = 0x08000000
	highPriorityClass = 0x00000080
)

var (
	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProc  = kernel32DLL.NewProc("GetCurrentProcess")
	procSetPriorityCls  = kernel32DLL.NewProc("SetPriorityClass")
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
	cmd := exec.Command("netsh", "interface", "tcp", "set", "global", "timestamps=enabled")
	hideWindow(cmd)
	_ = cmd.Run()
}

// UnloadWinDivertDriver stops and removes WinDivert kernel services so anti-cheats see a clean system.
func UnloadWinDivertDriver() {
	for _, svc := range []string{"WinDivert", "WinDivert14"} {
		stopCmd := exec.Command("sc", "stop", svc)
		hideWindow(stopCmd)
		_ = stopCmd.Run()

		delCmd := exec.Command("sc", "delete", svc)
		hideWindow(delCmd)
		_ = delCmd.Run()
	}
}
