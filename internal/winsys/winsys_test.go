package winsys

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestSystemBinaryAndDLLSearch(t *testing.T) {
	if err := EnableHardenedDLLSearch(); err != nil && runtime.GOOS == "windows" {
		t.Fatalf("EnableHardenedDLLSearch failed: %v", err)
	}
	netsh := SystemBinary("netsh.exe")
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(strings.ToLower(netsh), `\system32\netsh.exe`) {
			t.Fatalf("expected System32 path for netsh.exe, got %q", netsh)
		}
		if _, err := os.Stat(netsh); err != nil {
			t.Fatalf("SystemBinary(netsh.exe) not found: %v", err)
		}
	}
}

func TestAtomicWriteDurableAndReadBoundedNoReparse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	payload := []byte(`{"ok":true}`)
	if err := AtomicWriteDurable(path, payload, 0o600); err != nil {
		t.Fatalf("AtomicWriteDurable: %v", err)
	}
	got, err := ReadFileBoundedNoReparse(path, 64)
	if err != nil {
		t.Fatalf("ReadFileBoundedNoReparse: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	// Exceeding maxBytes must fail closed.
	if _, err := ReadFileBoundedNoReparse(path, 4); err == nil {
		t.Fatalf("expected size limit error")
	}

	// Missing file returns (false, nil) for IsReparsePoint and os.ErrNotExist for read.
	missing := filepath.Join(dir, "does-not-exist.json")
	rp, err := IsReparsePoint(missing)
	if err != nil || rp {
		t.Fatalf("missing IsReparsePoint = (%v, %v), want (false, nil)", rp, err)
	}
	if _, err := ReadFileBoundedNoReparse(missing, 64); !os.IsNotExist(err) {
		t.Fatalf("missing ReadFileBoundedNoReparse err = %v, want ErrNotExist", err)
	}
}

func TestRepoStaticNoRawSyscallNewLazyDLLOrBareSystemExec(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	bareExecRe := regexp.MustCompile(`exec\.Command(?:Context)?\([^)]*"(?:powershell|netsh|sc|schtasks|ipconfig|rundll32|taskkill)"`)

	err = filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repoRoot, p)
		text := string(raw)
		if strings.Contains(text, "syscall.NewLazyDLL(") {
			t.Errorf("%s still uses syscall.NewLazyDLL (use windows.NewLazySystemDLL)", rel)
		}
		if bareExecRe.MatchString(text) {
			t.Errorf("%s uses unqualified system exec.Command (use winsys.SystemBinary)", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir: %v", err)
	}
}
