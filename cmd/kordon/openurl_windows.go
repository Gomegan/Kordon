//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

var (
	shell32Open      = syscall.NewLazyDLL("shell32.dll")
	procShellExecute = shell32Open.NewProc("ShellExecuteW")
)

// openExternalURL launches tg://, https://, or localhost http:// URLs natively via
// Win32 ShellExecuteW (zero cmd.exe escaping bugs with '&' query params in tg://proxy links!).
func openExternalURL(raw string) error {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	target, err := syscall.UTF16PtrFromString(raw)
	if err != nil {
		return err
	}
	if procShellExecute.Find() == nil {
		const swShowNormal = 1
		r, _, _ := procShellExecute.Call(
			0,
			uintptr(unsafe.Pointer(verb)),
			uintptr(unsafe.Pointer(target)),
			0,
			0,
			swShowNormal,
		)
		// ShellExecuteW returns > 32 on success
		if r > 32 {
			return nil
		}
		return fmt.Errorf("не удалось открыть ссылку (код %d) — возможно, не установлен Telegram Desktop", r)
	}
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", raw).Start()
}
