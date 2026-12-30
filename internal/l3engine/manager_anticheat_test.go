package l3engine

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kordon/internal/dns"
)

func TestAntiCheatPauseCannotBeBypassed(t *testing.T) {
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "kordon-profile.json")
	m := NewManager(dir, profilePath)

	// Simulate an active anti-cheat pause without invoking UnloadWinDivertDriver().
	m.mu.Lock()
	m.pausedAC = true
	m.pausedBy = "Riot Vanguard"
	m.mu.Unlock()

	if err := m.Start(); !errors.Is(err, ErrPausedAntiCheat) {
		t.Fatalf("Start() expected ErrPausedAntiCheat, got %v", err)
	}
	if !m.Status().PausedAntiCheat {
		t.Fatalf("Start() cleared PausedAntiCheat")
	}

	if err := m.StartWithProfile(m.Profile()); !errors.Is(err, ErrPausedAntiCheat) {
		t.Fatalf("StartWithProfile() expected ErrPausedAntiCheat, got %v", err)
	}
	if !m.Status().PausedAntiCheat {
		t.Fatalf("StartWithProfile() cleared PausedAntiCheat")
	}

	if stop, err := m.StartProbeProcess(nil); !errors.Is(err, ErrPausedAntiCheat) || stop != nil {
		t.Fatalf("StartProbeProcess() expected (nil, ErrPausedAntiCheat), got stopNonNil=%v err=%v", stop != nil, err)
	}
	if !m.Status().PausedAntiCheat {
		t.Fatalf("StartProbeProcess() cleared PausedAntiCheat")
	}

	if err := m.ApplyProfileAndEnsureRunning(m.Profile()); !errors.Is(err, ErrPausedAntiCheat) {
		t.Fatalf("ApplyProfileAndEnsureRunning() expected ErrPausedAntiCheat, got %v", err)
	}
	if !m.Status().PausedAntiCheat {
		t.Fatalf("ApplyProfileAndEnsureRunning() cleared PausedAntiCheat")
	}

	// Cancel ctx only after checking Synthesize refuses immediately on pausedAC (never falls back to sequential!).
	s := NewSynthesizer(m, dns.NewResolver())
	if _, err := s.Synthesize(context.Background()); !errors.Is(err, ErrPausedAntiCheat) {
		t.Fatalf("Synthesize() expected ErrPausedAntiCheat, got %v", err)
	}
	if !m.Status().PausedAntiCheat {
		t.Fatalf("Synthesize() cleared PausedAntiCheat")
	}
}

func TestSynthesizeRespectsShouldStopAndCancel(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, filepath.Join(dir, "kordon-profile.json"))
	s := NewSynthesizer(m, dns.NewResolver())
	s.ShouldStop = func() bool { return true }

	if _, err := s.Synthesize(context.Background()); !errors.Is(err, ErrSynthStopped) {
		t.Fatalf("Synthesize() with ShouldStop=true expected ErrSynthStopped, got %v", err)
	}

	// Verify Cancel() cleanly aborts an in-flight synthesis call using a cancelled/waiting context hook.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s2 := NewSynthesizer(m, dns.NewResolver())
	s2.mu.Lock()
	s2.activeCancel = cancel
	s2.mu.Unlock()
	s2.Cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("expected Synthesizer.Cancel() to cancel active context, got %v", ctx.Err())
	}
}

func TestMutateProfileConcurrentSerialization(t *testing.T) {
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "kordon-profile.json")
	m := NewManager(dir, profilePath)

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		if _, err := m.MutateProfile(func(p *Profile) error {
			p.CustomDomains = []string{"alpha.example.com"}
			return nil
		}); err != nil {
			t.Errorf("mutate CustomDomains: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := m.MutateProfile(func(p *Profile) error {
			p.ExcludeDomains = []string{"beta.example.com"}
			return nil
		}); err != nil {
			t.Errorf("mutate ExcludeDomains: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := m.MutateProfile(func(p *Profile) error {
			p.QUICDropDomains = []string{"gamma.example.com"}
			return nil
		}); err != nil {
			t.Errorf("mutate QUICDropDomains: %v", err)
		}
	}()
	wg.Wait()

	loaded := LoadProfile(profilePath)
	if len(loaded.CustomDomains) != 1 || loaded.CustomDomains[0] != "alpha.example.com" ||
		len(loaded.ExcludeDomains) != 1 || loaded.ExcludeDomains[0] != "beta.example.com" ||
		len(loaded.QUICDropDomains) != 1 || loaded.QUICDropDomains[0] != "gamma.example.com" {
		t.Fatalf("concurrent MutateProfile lost updates: %+v", loaded)
	}
}

func TestApplyProfileWhilePausedDoesNotPersist(t *testing.T) {
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "paused-profile.json")
	m := NewManager(dir, profilePath)
	m.mu.Lock()
	m.pausedAC = true
	m.pausedBy = "EasyAntiCheat"
	m.mu.Unlock()

	p := m.Profile()
	p.CustomDomains = []string{"should-not-save.example.com"}
	if err := m.ApplyProfileAndEnsureRunning(p); !errors.Is(err, ErrPausedAntiCheat) {
		t.Fatalf("expected ErrPausedAntiCheat, got %v", err)
	}
	if _, err := exec.LookPath("cmd.exe"); err == nil {
		// Check on-disk profile was NOT created during anti-cheat pause.
		if loaded := LoadProfile(profilePath); len(loaded.CustomDomains) != 0 {
			t.Fatalf("profile persisted while paused for anti-cheat: %+v", loaded.CustomDomains)
		}
	}
}

func TestBoundedAutoSupervisionFatalCrashCallback(t *testing.T) {
	origUnload := unloadDriverHookFn
	var unloads atomic.Int32
	unloadDriverHookFn = func() error {
		unloads.Add(1)
		return nil
	}
	defer func() { unloadDriverHookFn = origUnload }()

	dir := t.TempDir()
	m := NewManager(dir, filepath.Join(dir, "profile.json"))
	m.superviseBackoffs = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	m.superviseUptimeOK = time.Minute

	fatalCh := make(chan error, 1)
	m.OnFatalCrash = func(err error) {
		// Must NOT deadlock when querying Status() inside OnFatalCrash (callback runs outside m.mu).
		_ = m.Status()
		fatalCh <- err
	}

	// 1. userStopped=true suppresses supervision and never invokes OnFatalCrash.
	c0 := &exec.Cmd{}
	m.mu.Lock()
	m.cmd = c0
	m.engineGen = 1
	m.startedAt = time.Now()
	m.userStopped = true
	m.running = true
	m.mu.Unlock()
	m.handleUnexpectedExit(c0, 1, errors.New("boom"))
	select {
	case err := <-fatalCh:
		t.Fatalf("unexpected OnFatalCrash when userStopped=true: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	// 2. Exhausting crash budget invokes UnloadWinDivertDriver and OnFatalCrash outside m.mu.
	c1 := &exec.Cmd{}
	m.mu.Lock()
	m.cmd = c1
	m.engineGen = 2
	m.startedAt = time.Now()
	m.userStopped = false
	m.crashCount = len(m.superviseBackoffs) // next crash exceeds budget immediately
	m.running = true
	m.mu.Unlock()
	m.handleUnexpectedExit(c1, 2, errors.New("fatal exit 1"))

	select {
	case err := <-fatalCh:
		if err == nil {
			t.Fatalf("expected non-nil fatal error")
		}
	case <-time.After(time.Second):
		t.Fatalf("OnFatalCrash did not fire or deadlocked")
	}
	if unloads.Load() < 1 {
		t.Fatalf("expected UnloadWinDivertDriver invoked on fatal crash")
	}
}
