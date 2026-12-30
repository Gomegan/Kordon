//go:build !windows

package winsys

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func EnableHardenedDLLSearch() error { return nil }

func SystemBinary(rel string) string { return filepath.Base(rel) }

func IsElevated() bool { return os.Geteuid() == 0 }

func CurrentUserSID() (string, error) { return fmt.Sprintf("uid:%d", os.Geteuid()), nil }

func IsReparsePoint(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, err
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}

func CheckNoReparseComponents(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("empty path")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	clean := filepath.Clean(abs)
	parts := strings.Split(strings.TrimLeft(clean, string(filepath.Separator)), string(filepath.Separator))
	cur := string(filepath.Separator)
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		cur = filepath.Join(cur, p)
		rp, err := IsReparsePoint(cur)
		if err != nil {
			return err
		}
		if rp {
			return fmt.Errorf("path component %s is a symlink", cur)
		}
	}
	return nil
}

func IsAdminOrSystemOwner(path string) (bool, error) { return true, nil }

func FileOwnerSID(path string) (string, error) { return CurrentUserSID() }

func EnsureAdminOnlyDir(dir string) error {
	if err := CheckNoReparseComponents(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

func IsPathWritableByNonAdmin(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return true, err
	}
	return info.Mode()&0o022 != 0, nil
}

func AtomicWriteDurable(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := CheckNoReparseComponents(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	rp, err := IsReparsePoint(clean)
	if err != nil {
		return err
	}
	if rp {
		return fmt.Errorf("refusing to overwrite symlink %s", clean)
	}
	if perm == 0 {
		perm = 0o600
	}
	tmp, err := os.CreateTemp(dir, ".kordon-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ReadFileBoundedNoReparse(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid maxBytes %d", maxBytes)
	}
	clean := filepath.Clean(path)
	if err := CheckNoReparseComponents(clean); err != nil {
		return nil, err
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds max size %d", clean, maxBytes)
	}
	return data, nil
}
