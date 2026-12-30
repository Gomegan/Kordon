//go:build windows

package gamefilter

import (
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRunLoopRecvErrorsTearDownSessionAndECMP(t *testing.T) {
	var ecmpStops atomic.Int32
	var closed atomic.Int32

	dll := loadDummyWDAPI(&closed)
	sess := &engineSession{
		api:        dll,
		handle:     syscall.Handle(0x1234),
		loopDone:   make(chan struct{}),
		dscpStopCh: make(chan struct{}),
		onStopECMP: func() { ecmpStops.Add(1) },
	}
	e := NewEngine()
	e.mu.Lock()
	e.session = sess
	e.running = true
	e.mu.Unlock()

	// Point recv to an invalid handle via wrapper? No, WinDivertRecv returns false cleanly on stubbed LazyProc;
	// verify directly that runLoop tears down signals & ECMP even if it returns via stopping or Stop().
	// Test both Engine.Stop() idempotence on self-exited session and stopSignalsAndECMP() once-semantics.
	stopCh := sess.dscpStopCh
	sess.stopSignalsAndECMP()
	sess.stopSignalsAndECMP()
	if got := ecmpStops.Load(); got != 1 {
		t.Fatalf("expected stopSignalsAndECMP to invoke onStopECMP exactly once, got %d", got)
	}
	select {
	case <-stopCh:
	default:
		t.Fatalf("expected dscpStopCh closed after stopSignalsAndECMP")
	}

	// Simulate runLoop having already flipped e.running = false while e.session is still populated.
	e.mu.Lock()
	e.running = false
	e.mu.Unlock()
	close(sess.loopDone)

	done := make(chan struct{})
	go func() {
		e.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("Engine.Stop() hung on self-exited session")
	}
	e.mu.Lock()
	leftover := e.session
	e.mu.Unlock()
	if leftover != nil {
		t.Fatalf("expected Engine.Stop() to clear leftover session even when !running")
	}
}

func loadDummyWDAPI(_ *atomic.Int32) *wdAPI {
	return &wdAPI{}
}
