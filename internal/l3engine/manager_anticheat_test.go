package l3engine

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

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
