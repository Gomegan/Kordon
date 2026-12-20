package engine

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Bundle embeds the complete zapret2 (winws2.exe, cygwin1.dll, WinDivert64.sys, WinDivert.dll),
// fake payload blobs, Lua desync scripts, and base hostlists directly inside Kordon.exe.
// User-editable/runtime lists (kordon-auto.txt, *-user.txt, kordon-ru-exclude.txt) are intentionally
// excluded so updates never overwrite user customizations.
//
//go:embed bin lua lists/ipset-all.txt lists/ipset-exclude.txt lists/list-exclude.txt lists/list-general.txt lists/list-google.txt
var Bundle embed.FS

const stampFileName = ".kordon-engine-stamp"

var requiredFiles = []string{
	filepath.Join("bin", "winws2.exe"),
	filepath.Join("bin", "cygwin1.dll"),
	filepath.Join("bin", "WinDivert64.sys"),
	filepath.Join("bin", "WinDivert.dll"),
	filepath.Join("lists", "list-exclude.txt"),
	filepath.Join("lua", "zapret-antidpi.lua"),
	filepath.Join("lua", "kordon-brain.lua"),
}

// ExtractTo ensures the embedded engine payload is unpacked into destDir.
// On subsequent launches with a matching SHA-256 stamp and intact core binaries, it returns immediately.
func ExtractTo(destDir string) error {
	if destDir == "" {
		return fmt.Errorf("empty engine destination directory")
	}
	stamp, err := computeBundleStamp()
	if err != nil {
		return fmt.Errorf("hash embedded engine: %w", err)
	}
	if isUpToDate(destDir, stamp) {
		return nil
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return fmt.Errorf("create engine directory %q: %w", destDir, err)
	}

	err = fs.WalkDir(Bundle, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if rel == "." {
			return nil
		}
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := Bundle.ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", rel, err)
		}
		if existing, rerr := os.ReadFile(target); rerr == nil && bytes.Equal(existing, data) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, data, 0o755); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
		if err := os.Rename(tmp, target); err != nil {
			// If an orphaned winws2.exe inside destDir holds bin/winws2.exe or its DLLs locked during update,
			// terminate only that exact path-matched orphan and retry once.
			if cleanupOrphanedWinws(destDir) {
				if rerr := os.Rename(tmp, target); rerr == nil {
					return nil
				}
			}
			_ = os.Remove(tmp)
			return fmt.Errorf("replace %s: %w", target, err)
		}
		return nil
	})
	if err != nil {
		return err
	}

	stampPath := filepath.Join(destDir, stampFileName)
	tmpStamp := stampPath + ".tmp"
	if err := os.WriteFile(tmpStamp, []byte(stamp), 0o644); err != nil {
		return fmt.Errorf("write engine stamp: %w", err)
	}
	return os.Rename(tmpStamp, stampPath)
}

func isUpToDate(destDir, wantStamp string) bool {
	got, err := os.ReadFile(filepath.Join(destDir, stampFileName))
	if err != nil || string(bytes.TrimSpace(got)) != wantStamp {
		return false
	}
	for _, rel := range requiredFiles {
		info, err := os.Stat(filepath.Join(destDir, rel))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
	}
	return true
}

func computeBundleStamp() (string, error) {
	h := sha256.New()
	err := fs.WalkDir(Bundle, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, err := Bundle.ReadFile(rel)
		if err != nil {
			return err
		}
		_, _ = h.Write([]byte(rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
