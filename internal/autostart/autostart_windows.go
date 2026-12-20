//go:build windows

package autostart

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const taskName = "KordonBypass"

var (
	cacheMu    sync.RWMutex
	cacheValid bool
	cacheValue bool
)

func queryTaskExists() bool {
	cmd := exec.Command("schtasks", "/Query", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.Run() == nil
}

// IsEnabled checks whether the Kordon Windows Scheduled Task (ONLOGON / HIGHEST) exists.
// Result is cached in memory so periodic UI status polling never spawns schtasks.exe mid-game.
func IsEnabled() bool {
	cacheMu.RLock()
	if cacheValid {
		v := cacheValue
		cacheMu.RUnlock()
		return v
	}
	cacheMu.RUnlock()

	v := queryTaskExists()
	cacheMu.Lock()
	cacheValue = v
	cacheValid = true
	cacheMu.Unlock()
	return v
}

// Enable registers Kordon in Windows Task Scheduler with highest privileges (no UAC prompt on login),
// explicitly allowing battery start, disabling stop-on-battery, and removing the default 72-hour kill limit!
func Enable(exePath string) error {
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		absExe = exePath
	}
	ps := `
$exe = $env:KORDON_EXE_PATH
$dir = Split-Path -Parent $exe
$a = New-ScheduledTaskAction -Execute $exe -Argument '-minimized' -WorkingDirectory $dir
$t = New-ScheduledTaskTrigger -AtLogOn
$p = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'KordonBypass' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null
`
	cmd := exec.Command("powershell", "-NoProfile", "-Command", ps)
	cmd.Env = append(os.Environ(), "KORDON_EXE_PATH="+absExe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Register-ScheduledTask failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	cacheMu.Lock()
	cacheValue = true
	cacheValid = true
	cacheMu.Unlock()
	return nil
}

// SyncPath silently updates the registered autostart task if Kordon.exe was moved to a new path
// (or refreshes legacy schtasks entries lacking battery/72h fixes).
func SyncPath(exePath string) {
	if !IsEnabled() {
		return
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		absExe = exePath
	}
	ps := `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$t = Get-ScheduledTask -TaskName 'KordonBypass' -ErrorAction SilentlyContinue
if ($t -and $t.Actions.Count -gt 0) {
  $exec = [string]$t.Actions[0].Execute
  $limit = [string]$t.Settings.ExecutionTimeLimit
  $noStopBat = (-not $t.Settings.StopIfGoingOnBatteries)
  $allowBat = [bool](-not $t.Settings.DisallowStartIfOnBatteries)
  Write-Output "$exec|$limit|$noStopBat|$allowBat"
}
`
	cmd := exec.Command("powershell", "-NoProfile", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.Output()
	if err != nil {
		return
	}
	line := strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff"))
	if line == "" {
		return
	}
	parts := strings.SplitN(line, "|", 4)
	if len(parts) < 4 {
		_ = Enable(absExe)
		return
	}
	curExec := strings.Trim(strings.TrimSpace(parts[0]), `"`)
	limit := strings.TrimSpace(parts[1])
	noStopBat := strings.EqualFold(strings.TrimSpace(parts[2]), "True")
	allowBat := strings.EqualFold(strings.TrimSpace(parts[3]), "True")
	needsRefresh := !strings.EqualFold(curExec, absExe) || limit != "PT0S" || !noStopBat || !allowBat
	if needsRefresh {
		_ = Enable(absExe)
	}
}

// Disable removes the Kordon Scheduled Task cleanly.
func Disable() error {
	cmd := exec.Command("schtasks", "/Delete", "/F", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil && queryTaskExists() {
		return fmt.Errorf("schtasks delete failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	cacheMu.Lock()
	cacheValue = false
	cacheValid = true
	cacheMu.Unlock()
	return nil
}
