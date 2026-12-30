package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"kordon/internal/winsys"
)

const maxLegacyFileBytes = 64 << 10

var legacyConfigFiles = []string{
	"kordon-profile.json",
	"kordon-isp-profiles.json",
	"kordon-dns-backup.json",
	"kordon-proxy-backup.json",
	"kordon-netthrottle-backup.json",
}

// resolveDataDir returns the persistent per-user application data directory
// (%LocalAppData%\Kordon on Windows) and whether it is a dedicated Kordon directory
// safe for cleanup on uninstall. Fallback to executable dir or "." returns isDedicated=false.
func resolveDataDir() (dir string, isDedicated bool) {
	var base string
	if runtime.GOOS == "windows" {
		base = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if base == "" {
			if cfg, err := os.UserConfigDir(); err == nil {
				base = cfg
			}
		}
	} else {
		if cfg, err := os.UserConfigDir(); err == nil {
			base = cfg
		}
	}
	if base != "" {
		candidate := filepath.Join(base, "Kordon")
		if err := winsys.CheckNoReparseComponents(candidate); err == nil {
			if err := os.MkdirAll(candidate, 0o700); err == nil {
				if err := winsys.CheckNoReparseComponents(candidate); err == nil {
					migrateLegacyFiles(candidate)
					return candidate, true
				}
			}
		} else {
			log.Printf("[kordon] предупреждение: каталог данных %q отклонён (%v)", candidate, err)
		}
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe), false
	}
	return ".", false
}

// resolveEngineDir returns the immutable engine extraction directory.
// On Windows it prefers %ProgramData%\Kordon\engine protected by an Admin+SYSTEM-only DACL
// to eliminate Medium->Admin LPE/TOCTOU risks; falls back to <dataDir>\engine only if unavailable.
func resolveEngineDir(dataDir string) string {
	if runtime.GOOS == "windows" {
		pd := strings.TrimSpace(os.Getenv("ProgramData"))
		if pd == "" {
			pd = `C:\ProgramData`
		}
		parent := filepath.Join(pd, "Kordon")
		eng := filepath.Join(parent, "engine")
		if err := winsys.EnsureAdminOnlyDir(parent); err == nil {
			if err := winsys.EnsureAdminOnlyDir(eng); err == nil {
				return eng
			} else {
				log.Printf("[engine] предупреждение: не удалось защитить ACL %q (%v) — откат на каталог пользователя с SHA-256 проверкой", eng, err)
			}
		} else {
			log.Printf("[engine] предупреждение: не удалось защитить ACL %q (%v) — откат на каталог пользователя с SHA-256 проверкой", parent, err)
		}
	}
	return filepath.Join(dataDir, "engine")
}

// safeUninstallPathOK ensures a candidate directory is strictly a dedicated non-reparse Kordon directory
// and never a drive root, user profile, Desktop, Downloads, Windows, or ProgramFiles folder.
func safeUninstallPathOK(dir string, isDedicated bool) error {
	if !isDedicated {
		return fmt.Errorf("отказ от удаления: каталог %q не является выделенным каталогом данных Kordon", dir)
	}
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return fmt.Errorf("отказ от удаления: небезопасный путь %q", dir)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return fmt.Errorf("abs(%q): %w", dir, err)
	}
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	if strings.EqualFold(clean, vol+string(filepath.Separator)) || strings.EqualFold(clean, vol) {
		return fmt.Errorf("отказ от удаления корневого каталога %q", clean)
	}
	if !strings.EqualFold(filepath.Base(clean), "Kordon") {
		return fmt.Errorf("отказ от удаления: ожидалось имя папки Kordon, получено %q", clean)
	}
	low := strings.ToLower(clean)
	for _, bad := range []string{
		strings.ToLower(strings.TrimSpace(os.Getenv("USERPROFILE"))),
		strings.ToLower(strings.TrimSpace(os.Getenv("SystemRoot"))),
		strings.ToLower(strings.TrimSpace(os.Getenv("ProgramFiles"))),
		strings.ToLower(strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))),
		strings.ToLower(strings.TrimSpace(os.Getenv("ProgramData"))),
		strings.ToLower(strings.TrimSpace(os.Getenv("LOCALAPPDATA"))),
	} {
		if bad != "" && low == filepath.Clean(bad) {
			return fmt.Errorf("отказ от удаления системного каталога %q", clean)
		}
	}
	parentBase := strings.ToLower(filepath.Base(filepath.Dir(clean)))
	if parentBase == "desktop" || parentBase == "downloads" {
		// Still safe only if basename is strictly Kordon, wait — allow if user didn't get redirected here?
		// Actually resolveDataDir only sets isDedicated=true under LOCALAPPDATA/UserConfigDir.
		return fmt.Errorf("отказ от удаления из пользовательского каталога %q", clean)
	}
	if err := winsys.CheckNoReparseComponents(clean); err != nil {
		return fmt.Errorf("отказ от удаления reparse-point %q: %w", clean, err)
	}
	return nil
}

// safeRemoveKordonDataDir deletes ONLY known Kordon artifacts inside a validated dedicated directory
// and removes the directory itself only when empty. Never runs blind os.RemoveAll on arbitrary folders.
func safeRemoveKordonDataDir(dataDir string, isDedicated bool) error {
	if err := safeUninstallPathOK(dataDir, isDedicated); err != nil {
		return err
	}
	clean := filepath.Clean(dataDir)
	var errs []error
	entries, err := os.ReadDir(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		low := strings.ToLower(name)
		knownDir := ent.IsDir() && (low == "engine" || low == "webview2")
		knownFile := !ent.IsDir() && ((strings.HasPrefix(low, "kordon-") && strings.HasSuffix(low, ".json")) ||
			low == "coexistence.json" ||
			low == "kordon.log" || low == "kordon.log.1" ||
			low == "kordon-crash.log" || low == "kordon-crash.log.1" ||
			low == "kordon-ui-crash.log" || low == "kordon-ui-crash.log.1")
		if !knownDir && !knownFile {
			continue
		}
		target := filepath.Join(clean, name)
		isRP, rerr := winsys.IsReparsePoint(target)
		if rerr != nil || isRP {
			errs = append(errs, fmt.Errorf("пропущен небезопасный элемент %s: %v", target, rerr))
			continue
		}
		if err := os.RemoveAll(target); err != nil {
			errs = append(errs, fmt.Errorf("удаление %s: %w", target, err))
		}
	}
	if rem, rerr := os.ReadDir(clean); rerr == nil && len(rem) == 0 {
		if err := os.Remove(clean); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("удаление %s: %w", clean, err))
		}
	}
	return errors.Join(errs...)
}

// safeRemoveProgramDataEngine cleans %ProgramData%\Kordon\engine on full uninstall when it exists.
func safeRemoveProgramDataEngine(engDir string) error {
	if strings.TrimSpace(engDir) == "" {
		return nil
	}
	clean := filepath.Clean(engDir)
	if !strings.EqualFold(filepath.Base(clean), "engine") {
		return nil
	}
	parent := filepath.Dir(clean)
	if err := safeUninstallPathOK(parent, strings.EqualFold(filepath.Base(parent), "Kordon")); err != nil {
		return err
	}
	if err := winsys.CheckNoReparseComponents(clean); err != nil {
		return err
	}
	if _, err := os.Stat(clean); os.IsNotExist(err) {
		return nil
	}
	if err := os.RemoveAll(clean); err != nil {
		return fmt.Errorf("удаление %s: %w", clean, err)
	}
	if rem, err := os.ReadDir(parent); err == nil && len(rem) == 0 {
		_ = os.Remove(parent)
	}
	return nil
}

// migrateLegacyFiles performs a one-time non-destructive copy of profile/ISP/backup JSON files
// from the executable's folder into %LocalAppData%\Kordon when upgrading from the folder build.
func migrateLegacyFiles(dataDir string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	exeDir := filepath.Dir(exe)
	if strings.EqualFold(filepath.Clean(exeDir), filepath.Clean(dataDir)) {
		return
	}
	for _, name := range legacyConfigFiles {
		src := filepath.Join(exeDir, name)
		dst := filepath.Join(dataDir, name)
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		raw, err := winsys.ReadFileBoundedNoReparse(src, maxLegacyFileBytes)
		if err != nil || len(raw) == 0 || !json.Valid(raw) {
			continue
		}
		_ = winsys.AtomicWriteDurable(dst, raw, 0o600)
	}
}
