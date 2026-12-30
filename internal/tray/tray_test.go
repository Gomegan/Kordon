//go:build windows

package tray

import (
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrayDispatcherFIFOAndCoalescingAndResumeThrottle(t *testing.T) {
	var (
		mu       sync.Mutex
		order    []int
		openHits atomic.Int32
		resHits  atomic.Int32
	)
	resRelease := make(chan struct{})

	d := newTrayDispatcher(Callbacks{
		OnOpenUI: func() {
			openHits.Add(1)
		},
		OnSystemResume: func() {
			resHits.Add(1)
			<-resRelease
		},
	})
	defer func() {
		close(resRelease)
		d.close()
	}()

	// 1. FIFO order on sequential enqueue
	done := make(chan struct{})
	for i := 1; i <= 4; i++ {
		v := i
		d.enqueue(func() {
			mu.Lock()
			order = append(order, v)
			mu.Unlock()
			if v == 4 {
				close(done)
			}
		})
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("FIFO dispatcher timed out")
	}
	mu.Lock()
	gotOrder := append([]int(nil), order...)
	mu.Unlock()
	if !reflect.DeepEqual(gotOrder, []int{1, 2, 3, 4}) {
		t.Fatalf("expected FIFO order [1 2 3 4], got %v", gotOrder)
	}

	// 2. 500ms coalescing on enqueueOpenUI
	d.enqueueOpenUI()
	d.enqueueOpenUI()
	d.enqueueOpenUI()
	time.Sleep(80 * time.Millisecond)
	if got := openHits.Load(); got != 1 {
		t.Fatalf("expected burst enqueueOpenUI coalesced to 1 call, got %d", got)
	}

	// 3. Single-flight + 10s throttle on triggerResume
	d.triggerResume()
	d.triggerResume()
	time.Sleep(50 * time.Millisecond)
	if got := resHits.Load(); got != 1 {
		t.Fatalf("expected concurrent triggerResume throttled to 1 call, got %d", got)
	}

	// 4. Close stops dispatcher cleanly without hang
	d.close()
	d.close()
	wgDone := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(time.Second):
		t.Fatalf("trayDispatcher worker did not exit after close()")
	}
}
