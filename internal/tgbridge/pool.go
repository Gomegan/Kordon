package tgbridge

import (
	"context"
	"sync"
	"time"
)

const (
	wsPoolTargetPerDC = 2
	wsPoolMaxAge      = 55 * time.Second // strictly below Cloudflare's 100s idle timeout
)

type pooledWS struct {
	ws        *wsConn
	route     string
	createdAt time.Time
}

// wsPool maintains a small lazy pool of pre-warmed WebSocket connections per active DC.
// A DC is only warmed AFTER Telegram first connects to it (zero background sockets when idle),
// eliminating the ~350-500ms cold TCP+TLS+WS handshake latency when opening new chats/photos.
type wsPool struct {
	mu        sync.Mutex
	closed    bool
	idle      map[int][]pooledWS
	refilling map[int]bool
	wg        sync.WaitGroup
}

func newWSPool() *wsPool {
	return &wsPool{
		idle:      make(map[int][]pooledWS, 8),
		refilling: make(map[int]bool, 8),
	}
}

// Pop returns a live pre-warmed WebSocket for dc if available, evicting any stale entries.
func (p *wsPool) Pop(dc int) (*wsConn, string, bool) {
	var stale []*wsConn
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, "", false
	}
	now := time.Now()
	bucket := p.idle[dc]
	for len(bucket) > 0 {
		item := bucket[0]
		bucket = bucket[1:]
		if item.ws == nil || item.ws.IsClosed() || now.Sub(item.createdAt) >= wsPoolMaxAge {
			if item.ws != nil {
				stale = append(stale, item.ws)
			}
			continue
		}
		p.idle[dc] = bucket
		p.mu.Unlock()
		for _, ws := range stale {
			_ = ws.Close()
		}
		return item.ws, item.route, true
	}
	p.idle[dc] = nil
	p.mu.Unlock()
	for _, ws := range stale {
		_ = ws.Close()
	}
	return nil, "", false
}

// ScheduleRefill asynchronously tops up dc's idle bucket up to wsPoolTargetPerDC.
func (p *wsPool) ScheduleRefill(ctx context.Context, dc int, dialFn func(context.Context) (*wsConn, string, error)) {
	var stale []*wsConn
	p.mu.Lock()
	if p.closed || p.refilling[dc] {
		p.mu.Unlock()
		return
	}
	// Prune stale sockets before counting
	now := time.Now()
	alive := p.idle[dc][:0]
	for _, item := range p.idle[dc] {
		if item.ws != nil && !item.ws.IsClosed() && now.Sub(item.createdAt) < wsPoolMaxAge {
			alive = append(alive, item)
		} else if item.ws != nil {
			stale = append(stale, item.ws)
		}
	}
	p.idle[dc] = alive
	need := wsPoolTargetPerDC - len(alive)
	if need <= 0 {
		p.mu.Unlock()
		for _, ws := range stale {
			_ = ws.Close()
		}
		return
	}
	p.refilling[dc] = true
	p.wg.Add(1)
	p.mu.Unlock()
	for _, ws := range stale {
		_ = ws.Close()
	}

	go func() {
		defer p.wg.Done()
		defer func() {
			p.mu.Lock()
			delete(p.refilling, dc)
			p.mu.Unlock()
		}()
		for i := 0; i < need; i++ {
			if ctx.Err() != nil {
				return
			}
			ws, route, err := dialFn(ctx)
			if err != nil {
				return
			}
			p.mu.Lock()
			if p.closed || len(p.idle[dc]) >= wsPoolTargetPerDC {
				p.mu.Unlock()
				_ = ws.Close()
				return
			}
			p.idle[dc] = append(p.idle[dc], pooledWS{
				ws:        ws,
				route:     route,
				createdAt: time.Now(),
			})
			p.mu.Unlock()
		}
	}()
}

// CloseAll closes every idle pooled socket immediately and prevents further additions.
func (p *wsPool) CloseAll() {
	p.mu.Lock()
	p.closed = true
	old := p.idle
	p.idle = make(map[int][]pooledWS)
	p.mu.Unlock()
	for _, bucket := range old {
		for _, item := range bucket {
			if item.ws != nil {
				_ = item.ws.Close()
			}
		}
	}
	p.wg.Wait()
}
