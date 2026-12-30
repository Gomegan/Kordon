//go:build windows

package main

import "golang.org/x/sys/windows"

var procFreeConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole")

// detachConsole hides the attached console window cleanly when launching into the system tray.
func detachConsole() {
	_, _, _ = procFreeConsole.Call()
}
