package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestLifecycleStateAntiCheatAndResumeBackoff(t *testing.T) {
	life := newLifecycleState()
	life.resumeBackoff = 150 * time.Millisecond

	if !life.ShouldPauseForAntiCheat() {
		t.Fatalf("expected ShouldPauseForAntiCheat=true initially")
	}
	life.userStopped.Store(true)
	if life.ShouldPauseForAntiCheat() {
		t.Fatalf("expected ShouldPauseForAntiCheat=false when userStopped")
	}
	if !life.ShouldSkipResumeAction(false) {
		t.Fatalf("expected resume skipped when userStopped")
	}
	life.userStopped.Store(false)
	life.shuttingDown.Store(true)
	if life.ShouldPauseForAntiCheat() {
		t.Fatalf("expected ShouldPauseForAntiCheat=false when shuttingDown")
	}
	life.shuttingDown.Store(false)

	now := time.Now()
	rel, ok := life.TryBeginResume(now)
	if !ok || rel == nil {
		t.Fatalf("expected first TryBeginResume to succeed")
	}
	// Single-flight blocks overlapping resume.
	if _, ok2 := life.TryBeginResume(now.Add(time.Second)); ok2 {
		t.Fatalf("expected overlapping TryBeginResume rejected")
	}
	rel()
	// Cooldown blocks immediate back-to-back resume.
	if _, ok3 := life.TryBeginResume(now.Add(50 * time.Millisecond)); ok3 {
		t.Fatalf("expected TryBeginResume within backoff rejected")
	}
	rel2, ok4 := life.TryBeginResume(now.Add(200 * time.Millisecond))
	if !ok4 || rel2 == nil {
		t.Fatalf("expected TryBeginResume after backoff to succeed")
	}
	rel2()
}

func TestShouldRunStartupAutostartSync(t *testing.T) {
	if !shouldRunStartupAutostartSync(false, false, false, false) {
		t.Fatalf("expected normal mode to sync autostart")
	}
	for _, tc := range [][4]bool{
		{true, false, false, false},
		{false, true, false, false},
		{false, false, true, false},
		{false, false, false, true},
	} {
		if shouldRunStartupAutostartSync(tc[0], tc[1], tc[2], tc[3]) {
			t.Fatalf("expected autostart sync skipped for flags %v", tc)
		}
	}
}

func TestRunParallelStopsRespectsContextCap(t *testing.T) {
	var fastDone atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()

	start := time.Now()
	runParallelStops(
		ctx,
		func() { time.Sleep(15 * time.Millisecond); fastDone.Store(true) },
		func() { time.Sleep(2 * time.Second) },
	)
	elapsed := time.Since(start)
	if !fastDone.Load() {
		t.Fatalf("expected fast stopper to finish before cap")
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("expected runParallelStops bounded by ctx timeout, took %v", elapsed)
	}
}

func TestSafeUninstallPathAndRemoveKordonDataDir(t *testing.T) {
	root := t.TempDir()
	kordonDir := filepath.Join(root, "Kordon")
	if err := os.MkdirAll(filepath.Join(kordonDir, "engine"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(kordonDir, "webview2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kordonDir, "kordon-profile.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(kordonDir, "coexistence.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Foreign user file inside Kordon dir must NOT be deleted!
	keepFile := filepath.Join(kordonDir, "personal-notes.txt")
	if err := os.WriteFile(keepFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := safeUninstallPathOK(kordonDir, false); err == nil {
		t.Fatalf("expected non-dedicated path rejected")
	}
	if err := safeUninstallPathOK(filepath.Join(root, "NotKordon"), true); err == nil {
		t.Fatalf("expected non-Kordon basename rejected")
	}
	if err := safeUninstallPathOK(filepath.Join(root, "Downloads", "Kordon"), true); err == nil {
		t.Fatalf("expected Downloads/Kordon rejected")
	}

	if err := safeRemoveKordonDataDir(kordonDir, true); err != nil {
		t.Fatalf("safeRemoveKordonDataDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(kordonDir, "kordon-profile.json")); !os.IsNotExist(err) {
		t.Fatalf("expected kordon-profile.json deleted")
	}
	if _, err := os.Stat(filepath.Join(kordonDir, "engine")); !os.IsNotExist(err) {
		t.Fatalf("expected engine dir deleted")
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("expected unrelated file %s preserved, err=%v", keepFile, err)
	}
}

func TestIsSafeExternalURLAndSingleInstanceFailClosed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	for _, okURL := range []string{
		"tg://proxy?server=1.2.3.4&port=443&secret=ee1234",
		"https://github.com/Gomegan/Kordon",
		"http://127.0.0.1:10809/?kordon_token=abc",
		"http://localhost:10809/",
	} {
		if !isSafeExternalURL(okURL) {
			t.Errorf("expected safe URL allowed: %q", okURL)
		}
	}
	for _, badURL := range []string{
		"tg://resolve?domain=evil",
		"http://evil.com/",
		"http://user:pass@127.0.0.1:10809/",
		"file:///C:/Windows/win.ini",
		"javascript:alert(1)",
		"https://github.com/a b",
		"https://github.com/" + strings.Repeat("a", 2100),
	} {
		if isSafeExternalURL(badURL) {
			t.Errorf("expected unsafe URL rejected: %q", badURL)
		}
	}

	orig := createMutexFn
	defer func() { createMutexFn = orig }()
	createMutexFn = func(name string) (syscall.Handle, error) {
		return 0, errors.New("access denied")
	}
	if rel, ok := acquireSingleInstance(); ok || rel != nil {
		t.Fatalf("expected acquireSingleInstance fail-closed on mutex error")
	}
}
