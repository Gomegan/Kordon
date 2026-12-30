package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
)

func TestRedactSensitiveLog(t *testing.T) {
	in := "open http://127.0.0.1:10809/?kordon_token=0123456789abcdef and tg://proxy?secret=ee0123456789abcdef0123456789abcdef"
	got := string(redactSensitiveLog([]byte(in)))
	if strings.Contains(got, "0123456789abcdef") {
		t.Fatalf("expected token and secret redacted, got %q", got)
	}
	if !strings.Contains(got, "kordon_token=%REDACTED%") || !strings.Contains(got, "secret=%REDACTED%") {
		t.Fatalf("expected redaction placeholders, got %q", got)
	}
	plain := "2026/12/30 16:30:04 [kordon] normal line\n"
	if string(redactSensitiveLog([]byte(plain))) != plain {
		t.Fatalf("expected plain log unchanged")
	}
}

func TestRotatingLogWriterPersistsRotatesAndRedacts(t *testing.T) {
	dir := t.TempDir()
	w, err := openRotatingLogWriter(dir, "kordon.log", 120)
	if err != nil {
		t.Fatalf("openRotatingLogWriter: %v", err)
	}
	defer w.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := fmt.Sprintf("entry=%d kordon_token=deadbeefcafe1234 padding-text\n", id)
			if _, werr := w.Write([]byte(msg)); werr != nil {
				t.Errorf("write %d: %v", id, werr)
			}
		}(i)
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	curBytes, err := os.ReadFile(filepath.Join(dir, "kordon.log"))
	if err != nil {
		t.Fatalf("read kordon.log: %v", err)
	}
	bakBytes, err := os.ReadFile(filepath.Join(dir, "kordon.log.1"))
	if err != nil {
		t.Fatalf("expected rotated backup kordon.log.1: %v", err)
	}
	combined := string(bakBytes) + string(curBytes)
	if strings.Contains(combined, "deadbeefcafe1234") {
		t.Fatalf("token leaked into persistent log: %q", combined)
	}
	if !strings.Contains(combined, "kordon_token=%REDACTED%") {
		t.Fatalf("expected redacted token in persistent log")
	}
}

func TestSetupCrashOutputPreservesExistingDumpAndRotatesWhenLarge(t *testing.T) {
	dirPreserve := t.TempDir()
	t.Cleanup(func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
	})

	path := filepath.Join(dirPreserve, "kordon-crash.log")
	seed := "panic: boom\n"
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	gotPath, prevSize, err := setupCrashOutput(dirPreserve, "kordon-crash.log", 1024)
	if err != nil {
		t.Fatalf("setupCrashOutput preserve: %v", err)
	}
	if gotPath != path || prevSize != int64(len(seed)) {
		t.Fatalf("unexpected path=%q prevSize=%d", gotPath, prevSize)
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != seed {
		t.Fatalf("expected existing crash dump preserved, got %q err=%v", string(after), err)
	}

	// Release the runtime's duplicated handle before testing rotation on a fresh directory
	// (Windows disallows renaming a file held open by the current process's SetCrashOutput fd).
	if err := debug.SetCrashOutput(nil, debug.CrashOptions{}); err != nil {
		t.Fatalf("reset crash output: %v", err)
	}

	dirRotate := t.TempDir()
	t.Cleanup(func() {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
	})
	rotPath := filepath.Join(dirRotate, "kordon-crash.log")
	big := strings.Repeat("x", 1500)
	if err := os.WriteFile(rotPath, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	_, prevSize2, err := setupCrashOutput(dirRotate, "kordon-crash.log", 1024)
	if err != nil {
		t.Fatalf("setupCrashOutput rotate: %v", err)
	}
	if prevSize2 != int64(len(big)) {
		t.Fatalf("expected prevSize2=%d, got %d", len(big), prevSize2)
	}
	if fi, err := os.Stat(rotPath + ".1"); err != nil || fi.Size() != int64(len(big)) {
		t.Fatalf("expected rotated .1 dump size=%d, err=%v", len(big), err)
	}
	if fi, err := os.Stat(rotPath); err != nil || fi.Size() != 0 {
		t.Fatalf("expected fresh empty crash log after rotate, err=%v", err)
	}
}
