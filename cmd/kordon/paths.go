package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// resolveDataDir returns the persistent per-user application data directory
// (%LocalAppData%\Kordon on Windows) so a standalone Kordon.exe placed on the Desktop
// or in Downloads never litters neighboring JSON/engine files.
func resolveDataDir() string {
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
		dir := filepath.Join(base, "Kordon")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			migrateLegacyFiles(dir)
			return dir
		}
	}
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return "."
}

// migrateLegacyFiles performs a one-time non-destructive copy of profile/ISP/DNS files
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
	for _, name := range []string{"kordon-profile.json", "kordon-isp-profiles.json", "kordon-dns-backup.json"} {
		src := filepath.Join(exeDir, name)
		dst := filepath.Join(dataDir, name)
		if _, err := os.Stat(dst); err == nil {
			continue
		}
		raw, err := os.ReadFile(src)
		if err != nil || len(raw) == 0 {
			continue
		}
		_ = os.WriteFile(dst, raw, 0o644)
	}
}
