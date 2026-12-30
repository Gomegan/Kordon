//go:build windows

package autostart

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"kordon/internal/winsys"
)

const (
	taskName       = "KordonBypass"
	cacheTTL       = 20 * time.Second
	taskCmdTimeout = 8 * time.Second
)

var (
	opMu       sync.Mutex
	cacheMu    sync.RWMutex
	cacheValid bool
	cacheValue bool
	cacheAt    time.Time
	cacheGen   uint64

	queryTaskExistsFn = defaultQueryTaskExists
)

func defaultQueryTaskExists() bool {
	ctx, cancel := context.WithTimeout(context.Background(), taskCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("schtasks.exe"), "/Query", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.Run() == nil
}

// IsEnabled checks whether the Kordon Windows Scheduled Task (ONLOGON / HIGHEST) exists.
// Result is cached with a short TTL and generation guard so stale queries never overwrite mutations.
func IsEnabled() bool {
	cacheMu.RLock()
	if cacheValid && time.Since(cacheAt) < cacheTTL {
		v := cacheValue
		cacheMu.RUnlock()
		return v
	}
	myGen := cacheGen
	cacheMu.RUnlock()

	v := queryTaskExistsFn()
	cacheMu.Lock()
	if cacheGen == myGen {
		cacheValue = v
		cacheValid = true
		cacheAt = time.Now()
	}
	cacheMu.Unlock()
	return v
}

func checkCrossAccountExecutableSafety(absExe string) error {
	tokSID, terr := winsys.CurrentUserSID()
	ownerSID, oerr := winsys.FileOwnerSID(absExe)
	if terr != nil || oerr != nil {
		return nil
	}
	if strings.EqualFold(tokSID, ownerSID) {
		return nil
	}
	// Cross-account UAC elevation: refuse registering Highest-privilege task on a file writable by non-admins.
	writable, err := winsys.IsPathWritableByNonAdmin(absExe)
	if err != nil {
		return fmt.Errorf("не удалось проверить права доступа на %q: %w", absExe, err)
	}
	if writable {
		return fmt.Errorf("отказ в автозапуске: %q доступен для записи обычным пользователям при повышении прав под другой учётной записью администратора (переместите Kordon.exe в Program Files\\Kordon)", absExe)
	}
	return nil
}

// Enable registers Kordon in Windows Task Scheduler with highest privileges (no UAC prompt on login),
// explicitly allowing battery start, disabling stop-on-battery, and removing the default 72-hour kill limit!
func Enable(exePath string) error {
	opMu.Lock()
	defer opMu.Unlock()
	return enableLocked(exePath)
}

func enableLocked(exePath string) error {
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		absExe = exePath
	}
	if err := checkCrossAccountExecutableSafety(absExe); err != nil {
		return err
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
	ctx, cancel := context.WithTimeout(context.Background(), taskCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-Command", ps)
	cmd.Env = append(os.Environ(), "KORDON_EXE_PATH="+absExe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Register-ScheduledTask failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	cacheMu.Lock()
	cacheGen++
	cacheValue = true
	cacheValid = true
	cacheAt = time.Now()
	cacheMu.Unlock()
	return nil
}

// SyncPath silently updates the registered autostart task if Kordon.exe was moved to a new path
// (or refreshes legacy schtasks entries lacking battery/72h fixes). Serialized with Enable/Disable.
func SyncPath(exePath string) {
	opMu.Lock()
	defer opMu.Unlock()
	if !queryTaskExistsFn() {
		cacheMu.Lock()
		cacheGen++
		cacheValue = false
		cacheValid = true
		cacheAt = time.Now()
		cacheMu.Unlock()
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
	ctx, cancel := context.WithTimeout(context.Background(), taskCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-Command", ps)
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
		_ = enableLocked(absExe)
		return
	}
	curExec := strings.Trim(strings.TrimSpace(parts[0]), `"`)
	limit := strings.TrimSpace(parts[1])
	noStopBat := strings.EqualFold(strings.TrimSpace(parts[2]), "True")
	allowBat := strings.EqualFold(strings.TrimSpace(parts[3]), "True")
	// Never downgrade a protected Program Files registration to a user-writable temp/Downloads copy.
	if pf := strings.ToLower(strings.TrimSpace(os.Getenv("ProgramFiles"))); pf != "" &&
		strings.HasPrefix(strings.ToLower(curExec), pf) &&
		!strings.HasPrefix(strings.ToLower(absExe), pf) {
		return
	}
	needsRefresh := !strings.EqualFold(curExec, absExe) || limit != "PT0S" || !noStopBat || !allowBat
	if needsRefresh {
		_ = enableLocked(absExe)
	}
}

// Disable removes the Kordon Scheduled Task cleanly.
func Disable() error {
	opMu.Lock()
	defer opMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), taskCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("schtasks.exe"), "/Delete", "/F", "/TN", taskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil && queryTaskExistsFn() {
		return fmt.Errorf("schtasks delete failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	cacheMu.Lock()
	cacheGen++
	cacheValue = false
	cacheValid = true
	cacheAt = time.Now()
	cacheMu.Unlock()
	return nil
}
