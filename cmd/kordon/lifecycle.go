package main

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const defaultResumeBackoff = 30 * time.Second

// LifecycleState coordinates startup/shutdown/sleep-resume/anti-cheat transitions without races
// or overlapping recovery storms.
type LifecycleState struct {
	mu             sync.Mutex
	userStopped    atomic.Bool
	shuttingDown   atomic.Bool
	resumeInFlight atomic.Bool
	lastResumeAt   time.Time
	resumeBackoff  time.Duration
}

func newLifecycleState() *LifecycleState {
	return &LifecycleState{
		resumeBackoff: defaultResumeBackoff,
	}
}

// ShouldPauseForAntiCheat reports whether an automatic anti-cheat pause should execute now.
func (l *LifecycleState) ShouldPauseForAntiCheat() bool {
	return !l.userStopped.Load() && !l.shuttingDown.Load()
}

// ShouldSkipResumeAction reports whether power-resume recovery must be skipped.
func (l *LifecycleState) ShouldSkipResumeAction(pausedAC bool) bool {
	return l.userStopped.Load() || l.shuttingDown.Load() || pausedAC
}

// TryBeginResume enforces single-flight + cooldown backoff for WM_POWERBROADCAST resume events.
func (l *LifecycleState) TryBeginResume(now time.Time) (release func(), ok bool) {
	if l.userStopped.Load() || l.shuttingDown.Load() {
		return nil, false
	}
	if !l.resumeInFlight.CompareAndSwap(false, true) {
		return nil, false
	}
	backoff := l.resumeBackoff
	if backoff <= 0 {
		backoff = defaultResumeBackoff
	}
	l.mu.Lock()
	if !l.lastResumeAt.IsZero() && now.Sub(l.lastResumeAt) < backoff {
		l.mu.Unlock()
		l.resumeInFlight.Store(false)
		return nil, false
	}
	l.lastResumeAt = now
	l.mu.Unlock()
	return func() {
		l.resumeInFlight.Store(false)
	}, true
}

// shouldRunStartupAutostartSync disables mutating Windows Scheduled Tasks during one-shot/child modes.
func shouldRunStartupAutostartSync(synthOnly, restoreDNS, diagBaseline, uiWindow bool) bool {
	return !synthOnly && !restoreDNS && !diagBaseline && !uiWindow
}

// runParallelStops executes all shutdown callbacks concurrently, returning as soon as all finish
// or ctx deadline expires (preventing cumulative sequential shutdown stalls during OS reboot).
func runParallelStops(ctx context.Context, fns ...func()) {
	if len(fns) == 0 {
		return
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		wg.Add(1)
		go func(f func()) {
			defer wg.Done()
			f()
		}(fn)
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
