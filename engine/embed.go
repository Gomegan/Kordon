package engine

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"kordon/internal/winsys"
)

// Bundle embeds the complete zapret2 (winws2.exe, cygwin1.dll, WinDivert64.sys, WinDivert.dll),
// fake payload blobs, Lua desync scripts, and base hostlists directly inside Kordon.exe.
// User-editable/runtime lists (kordon-auto.txt, *-user.txt, kordon-ru-exclude.txt) are intentionally
// excluded so updates never overwrite user customizations.
//
//go:embed bin lua lists/ipset-all.txt lists/ipset-exclude.txt lists/list-exclude.txt lists/list-general.txt lists/list-google.txt
var Bundle embed.FS

const stampFileName = ".kordon-engine-stamp"

type embeddedManifest struct {
	stamp  string
	hashes map[string][32]byte // slash-normalized rel path -> SHA-256
	binSet map[string]bool     // lowercase basenames allowed inside bin/
	luaSet map[string]bool     // lowercase basenames allowed inside lua/
}

func buildEmbeddedManifest() (*embeddedManifest, error) {
	m := &embeddedManifest{
		hashes: make(map[string][32]byte),
		binSet: make(map[string]bool),
		luaSet: make(map[string]bool),
	}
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
		sum := sha256.Sum256(data)
		m.hashes[rel] = sum
		if strings.HasPrefix(rel, "bin/") {
			m.binSet[strings.ToLower(d.Name())] = true
		} else if strings.HasPrefix(rel, "lua/") {
			m.luaSet[strings.ToLower(d.Name())] = true
		}
		_, _ = h.Write([]byte(rel))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.stamp = hex.EncodeToString(h.Sum(nil))
	return m, nil
}

// ExtractTo ensures the embedded engine payload is unpacked into destDir with full
// per-file SHA-256 verification, reparse-point rejection, exclusive temp writes, and
// removal of unexpected extra files in bin/ and lua/ (anti-DLL-hijack & anti-LPE).
func ExtractTo(destDir string) error {
	if strings.TrimSpace(destDir) == "" {
		return fmt.Errorf("empty engine destination directory")
	}
	if err := winsys.CheckNoReparseComponents(destDir); err != nil {
		return fmt.Errorf("unsafe engine directory %q: %w", destDir, err)
	}
	man, err := buildEmbeddedManifest()
	if err != nil {
		return fmt.Errorf("hash embedded engine: %w", err)
	}
	if isUpToDateManifest(destDir, man) {
		return nil
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return fmt.Errorf("create engine directory %q: %w", destDir, err)
	}
	if err := winsys.CheckNoReparseComponents(destDir); err != nil {
		return fmt.Errorf("unsafe engine directory %q: %w", destDir, err)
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
			if err := winsys.CheckNoReparseComponents(target); err != nil {
				return err
			}
			return os.MkdirAll(target, 0o700)
		}
		wantSum := man.hashes[rel]
		if gotSum, herr := hashDiskFileNoReparse(target); herr == nil && gotSum == wantSum {
			return nil
		}
		data, err := Bundle.ReadFile(rel)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", rel, err)
		}
		parent := filepath.Dir(target)
		if err := winsys.CheckNoReparseComponents(parent); err != nil {
			return err
		}
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
		if isRP, rerr := winsys.IsReparsePoint(target); rerr != nil || isRP {
			return fmt.Errorf("refusing to overwrite reparse point %s: %v", target, rerr)
		}
		tmpFile, err := os.CreateTemp(parent, ".kordon-ext-*")
		if err != nil {
			return fmt.Errorf("create temp for %s: %w", target, err)
		}
		tmp := tmpFile.Name()
		if _, err := tmpFile.Write(data); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("write %s: %w", target, err)
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("sync %s: %w", target, err)
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("close %s: %w", target, err)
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

	// Purge any unexpected/planted files (e.g. decoy wlanapi.dll or rogue .lua) in bin/ and lua/.
	if err := purgeUnexpectedFiles(filepath.Join(destDir, "bin"), man.binSet); err != nil {
		return err
	}
	if err := purgeUnexpectedFiles(filepath.Join(destDir, "lua"), man.luaSet); err != nil {
		return err
	}

	stampPath := filepath.Join(destDir, stampFileName)
	return winsys.AtomicWriteDurable(stampPath, []byte(man.stamp), 0o600)
}

func purgeUnexpectedFiles(dir string, allowed map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if !ent.IsDir() && allowed[strings.ToLower(name)] {
			continue
		}
		target := filepath.Join(dir, name)
		if err := os.RemoveAll(target); err != nil {
			return fmt.Errorf("purge unexpected engine file %s: %w", target, err)
		}
	}
	return nil
}

func hasUnexpectedFiles(dir string, allowed map[string]bool) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, ent := range entries {
		if ent.IsDir() || !allowed[strings.ToLower(ent.Name())] {
			return true
		}
	}
	return false
}

func hashDiskFileNoReparse(path string) ([32]byte, error) {
	var zero [32]byte
	isRP, err := winsys.IsReparsePoint(path)
	if err != nil || isRP {
		if err == nil {
			err = fmt.Errorf("reparse point rejected")
		}
		return zero, err
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return zero, fmt.Errorf("not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 64<<20)); err != nil {
		return zero, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func isUpToDateManifest(destDir string, man *embeddedManifest) bool {
	if err := winsys.CheckNoReparseComponents(destDir); err != nil {
		return false
	}
	got, err := winsys.ReadFileBoundedNoReparse(filepath.Join(destDir, stampFileName), 256)
	if err != nil || string(bytes.TrimSpace(got)) != man.stamp {
		return false
	}
	for rel, wantSum := range man.hashes {
		target := filepath.Join(destDir, filepath.FromSlash(rel))
		gotSum, err := hashDiskFileNoReparse(target)
		if err != nil || gotSum != wantSum {
			return false
		}
	}
	if hasUnexpectedFiles(filepath.Join(destDir, "bin"), man.binSet) {
		return false
	}
	if hasUnexpectedFiles(filepath.Join(destDir, "lua"), man.luaSet) {
		return false
	}
	return true
}
