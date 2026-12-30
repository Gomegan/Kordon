//go:build windows

package main

import (
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"kordon/internal/winsys"
)

var (
	shell32Open      = windows.NewLazySystemDLL("shell32.dll")
	procShellExecute = shell32Open.NewProc("ShellExecuteW")
)

func isSafeExternalURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == ' ' {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "tg":
		return strings.EqualFold(u.Host, "proxy")
	case "https":
		return u.Hostname() != ""
	case "http":
		h := strings.TrimSpace(u.Hostname())
		if strings.EqualFold(h, "localhost") {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

// openExternalURL launches tg://proxy, https://, or loopback http:// URLs natively via
// Win32 ShellExecuteW (zero cmd.exe escaping bugs with '&' query params in tg://proxy links!).
func openExternalURL(raw string) error {
	if !isSafeExternalURL(raw) {
		return fmt.Errorf("отклонён небезопасный URL")
	}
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
	cmd := exec.Command(winsys.SystemBinary("rundll32.exe"), "url.dll,FileProtocolHandler", raw)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
