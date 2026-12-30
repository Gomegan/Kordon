//go:build windows

package autostart

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestIsEnabledCachesAndRespectsGeneration(t *testing.T) {
	origFn := queryTaskExistsFn
	defer func() {
		queryTaskExistsFn = origFn
		cacheMu.Lock()
		cacheValid = false
		cacheGen++
		cacheMu.Unlock()
	}()

	var calls atomic.Int32
	queryTaskExistsFn = func() bool {
		calls.Add(1)
		return true
	}
	cacheMu.Lock()
	cacheValid = false
	cacheAt = time.Time{}
	cacheMu.Unlock()

	if !IsEnabled() {
		t.Fatalf("expected true from stubbed query")
	}
	if !IsEnabled() {
		t.Fatalf("expected cached true")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 cached query within TTL, got %d", got)
	}

	// Expired TTL re-queries cleanly.
	cacheMu.Lock()
	cacheAt = time.Now().Add(-cacheTTL - time.Second)
	cacheMu.Unlock()
	queryTaskExistsFn = func() bool {
		calls.Add(1)
		return false
	}
	if IsEnabled() {
		t.Fatalf("expected false after TTL expiry")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 queries after TTL expiry, got %d", got)
	}
}
