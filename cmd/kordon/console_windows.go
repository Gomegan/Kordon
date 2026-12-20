//go:build windows

package main

import "syscall"

var procFreeConsole = syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole")

// detachConsole hides the attached console window cleanly when launching into the system tray.
func detachConsole() {
	_, _, _ = procFreeConsole.Call()
}
