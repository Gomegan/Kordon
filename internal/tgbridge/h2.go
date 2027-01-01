package tgbridge

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/dns"
)

const (
	h2MaxPacketBytes     = 4 * 1024 * 1024
	h2MaxPlainPadding    = 256
	h2MaxChannelRequests = 12
	h2MaxChannelBytes    = 8 * 1024 * 1024
	h2MaxLaneRequests    = 64
	h2MaxLaneBytes       = 16 * 1024 * 1024
	h2ReplyQueueCap      = 16

	h2TransportLanes    = 5
	h2SocketBufferBytes = 1024 * 1024

	h2PreflightCacheTTL = 5 * time.Minute
	h2CooldownDuration  = 30 * time.Second
	h2RequestTimeout    = 65 * time.Second
	h2BodyStallTimeout  = 6 * time.Second

	h2ReplayHistoryMax   = 16
	h2ReplayHistoryBytes = 64 * 1024
	h2MaxChannelReplays  = 2
	h2ReplayMaxAttempts  = 3
)

type h2TimingConfig struct {
	requestTimeout     time.Duration
	bodyStallTimeout   time.Duration
	replayIdleWait     time.Duration
	replayOverdue      time.Duration
	replayCheckTick    time.Duration
	replayMaxAge       time.Duration
	replaySlotRotate   time.Duration
	replayRetryBackoff time.Duration
}

func defaultH2Timing() h2TimingConfig {
	return h2TimingConfig{
		requestTimeout:     h2RequestTimeout,
		bodyStallTimeout:   h2BodyStallTimeout,
		replayIdleWait:     650 * time.Millisecond,
		replayOverdue:      1500 * time.Millisecond,
		replayCheckTick:    250 * time.Millisecond,
		replayMaxAge:       30 * time.Second,
		replaySlotRotate:   30 * time.Second,
		replayRetryBackoff: 1500 * time.Millisecond,
	}
}

func tgBridgeTLSConfig(serverName string, nextProtos []string) *tls.Config {
	// Pin classic X25519/P-256/P-384 (matching Flowseal's set_x25519) so Go 1.24's
	// ~1750-byte X25519MLKEM768 PQ ClientHello never splits across 2 TCP packets
	// or degrades winws2 single-packet Cloudflare TLS desync!
	return &tls.Config{
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
		NextProtos:       nextProtos,
	}
}

type h2PreflightState struct {
	ok      bool
	checked time.Time
}

type h2Lane struct {
	mu          sync.Mutex
	cond        *sync.Cond
	inflight    int
	queuedBytes int
	channels    map[*h2Channel]struct{}
}

func newH2Lane() *h2Lane {
	l := &h2Lane{
		channels: make(map[*h2Channel]struct{}, 8),
	}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *h2Lane) register(ch *h2Channel) {
	l.mu.Lock()
	l.channels[ch] = struct{}{}
	l.mu.Unlock()
}

func (l *h2Lane) unregister(ch *h2Channel) {
	l.mu.Lock()
	delete(l.channels, ch)
	l.mu.Unlock()
}

func (l *h2Lane) hasCapacityLocked(n int) bool {
	return l.inflight < h2MaxLaneRequests && l.queuedBytes+n <= h2MaxLaneBytes
}

func (l *h2Lane) hasCapacity(n int) bool {
	l.mu.Lock()
	ok := l.hasCapacityLocked(n)
	l.mu.Unlock()
	return ok
}

func (l *h2Lane) tryReserve(n int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.hasCapacityLocked(n) {
		return false
	}
	l.inflight++
	l.queuedBytes += n
	return true
}

func (l *h2Lane) reserve(ctx context.Context, n int, onWait func(bool)) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.hasCapacityLocked(n) {
		if onWait != nil {
			onWait(true)
			defer onWait(false)
		}
		stop := context.AfterFunc(ctx, func() {
			l.mu.Lock()
			l.cond.Broadcast()
			l.mu.Unlock()
		})
		defer stop()
		for !l.hasCapacityLocked(n) && ctx.Err() == nil {
			l.cond.Wait()
		}
	}
	if ctx.Err() != nil {
		return false
	}
	l.inflight++
	l.queuedBytes += n
	return true
}

func (l *h2Lane) release(n int) {
	l.mu.Lock()
	l.inflight--
	if l.inflight < 0 {
		l.inflight = 0
	}
	l.queuedBytes -= n
	if l.queuedBytes < 0 {
		l.queuedBytes = 0
	}
	l.cond.Broadcast()
	l.mu.Unlock()
}

func (l *h2Lane) snapshotChannels() []*h2Channel {
	l.mu.Lock()
	out := make([]*h2Channel, 0, len(l.channels))
	for ch := range l.channels {
		out = append(out, ch)
	}
	l.mu.Unlock()
	return out
}

// h2TransportSlot wraps an independent HTTP/2 client+transport so each slot opens its own
// TCP socket (separate ephemeral source port -> separate Rostelecom ECMP branch!).
type h2TransportSlot struct {
	client     *http.Client
	inflight   atomic.Int64
	ewmaMs     atomic.Int64
	ewmaKBps   atomic.Int64
	consecErrs atomic.Int32
	lastReset  atomic.Int64 // UnixNano
	resetSeq   atomic.Uint64
}

// h2MediaClient multiplexes Telegram media-DC MTProto packets over a multi-lane ECMP-striped
// pool of persistent HTTP/2 TLS 1.3 connections to https://kws{dc}.<cf-domain>/api using
// Flowseal/tg-ws-proxy's full MTProto-over-H2 replay & server-queue drain protocol.
type h2MediaClient struct {
	client *http.Client // kept for backward compatibility with unit tests that replace h2.client directly
	slots  []*h2TransportSlot
	timing h2TimingConfig

	mu        sync.RWMutex
	preflight map[string]h2PreflightState
	lanes     map[string]*h2Lane

	requests  atomic.Uint64
	replays   atomic.Uint64
	rotations atomic.Uint64
	errCount  atomic.Uint64
}

func newH2Transport(resolver *dns.Resolver, slotIdx int, resetSeq *atomic.Uint64) *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    4,
		MaxResponseHeaderBytes: 64 << 10,
		IdleConnTimeout:        50 * time.Second, // strictly below Cloudflare's 100s idle drop
		TLSHandshakeTimeout:    h2TLSHandshakeTimeout,
		TLSClientConfig:        tgBridgeTLSConfig("", []string{"h2", "http/1.1"}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				dialer := &net.Dialer{Timeout: h2TCPDialTimeout, KeepAlive: 30 * time.Second}
				conn, derr := dialer.DialContext(ctx, "tcp4", addr)
				if derr == nil {
					tuneTCPSocket(conn, h2SocketBufferBytes)
				}
				return conn, derr
			}
			seq := uint64(0)
			if resetSeq != nil {
				seq = resetSeq.Load()
			}
			return dialFastestTCP(ctx, resolver, "", host, port, h2TCPDialRace, slotIdx+int(seq), h2TCPDialTimeout, h2SocketBufferBytes)
		},
	}
}

func newH2MediaClient(resolver *dns.Resolver) *h2MediaClient {
	slots := make([]*h2TransportSlot, h2TransportLanes)
	for i := range slots {
		slot := &h2TransportSlot{}
		slot.client = &http.Client{Transport: newH2Transport(resolver, i, &slot.resetSeq)}
		slots[i] = slot
	}
	return &h2MediaClient{
		client:    slots[0].client,
		slots:     slots,
		timing:    defaultH2Timing(),
		preflight: make(map[string]h2PreflightState, 16),
		lanes:     make(map[string]*h2Lane, 8),
	}
}

// useLegacyClient reports whether a test replaced h.client directly (bypassing the multi-lane slot pool).
func (h *h2MediaClient) useLegacyClient() bool {
	return h.client != nil && (len(h.slots) == 0 || h.slots[0] == nil || h.slots[0].client != h.client)
}

func (h *h2MediaClient) pickSlot(avoidIdx int) (int, *h2TransportSlot) {
	if len(h.slots) == 0 || h.useLegacyClient() {
		return -1, nil
	}
	bestIdx := -1
	var bestScore int64
	// First pass tries to honor avoidIdx (used for replay hedging and stale-conn retries).
	for pass := 0; pass < 2; pass++ {
		for i, s := range h.slots {
			if s == nil || s.client == nil {
				continue
			}
			if pass == 0 && avoidIdx >= 0 && i == avoidIdx {
				continue
			}
			baseMs := s.ewmaMs.Load()
			if baseMs <= 0 {
				baseMs = 80
			}
			score := baseMs + s.inflight.Load()*35 + int64(s.consecErrs.Load())*500
			if kbps := s.ewmaKBps.Load(); kbps > 0 {
				if kbps < 800 {
					score += 800 - kbps
				} else if kbps > 1500 {
					bonus := (kbps - 1500) / 25
					if bonus > 120 {
						bonus = 120
					}
					score -= bonus
				}
			}
			if bestIdx == -1 || score < bestScore {
				bestIdx = i
				bestScore = score
			}
		}
		if bestIdx != -1 {
			return bestIdx, h.slots[bestIdx]
		}
	}
	return -1, nil
}

func (h *h2MediaClient) maybeRotateSlowSlot(idx int, slot *h2TransportSlot) {
	if slot == nil || slot.inflight.Load() > 1 {
		return
	}
	needRotate := false
	cooldown := 15 * time.Second

	if slot.ewmaMs.Load() > 700 {
		for i, other := range h.slots {
			if i == idx || other == nil {
				continue
			}
			if ewma := other.ewmaMs.Load(); ewma > 0 && ewma < 220 {
				needRotate = true
				break
			}
		}
	}
	if !needRotate {
		if kbps := slot.ewmaKBps.Load(); kbps > 0 && kbps < 600 {
			hasFastSibling := false
			for i, other := range h.slots {
				if i == idx || other == nil {
					continue
				}
				if okbps := other.ewmaKBps.Load(); okbps >= 1200 || (okbps > 0 && okbps >= kbps*2) {
					hasFastSibling = true
					break
				}
			}
			if hasFastSibling {
				needRotate = true
				cooldown = 15 * time.Second
			} else if kbps < 450 {
				needRotate = true
				cooldown = 30 * time.Second
			}
		}
	}
	if !needRotate {
		return
	}
	nowNs := time.Now().UnixNano()
	prev := slot.lastReset.Load()
	if nowNs-prev <= int64(cooldown) {
		return
	}
	if slot.lastReset.CompareAndSwap(prev, nowNs) {
		slot.ewmaMs.Store(0)
		slot.ewmaKBps.Store(0)
		slot.consecErrs.Store(0)
		slot.resetSeq.Add(1)
		slot.client.CloseIdleConnections()
		h.rotations.Add(1)
	}
}

func (h *h2MediaClient) laneFor(host string) *h2Lane {
	h.mu.RLock()
	l := h.lanes[host]
	h.mu.RUnlock()
	if l != nil {
		return l
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if l = h.lanes[host]; l == nil {
		l = newH2Lane()
		h.lanes[host] = l
	}
	return l
}

func (h *h2MediaClient) CloseIdle() {
	if h == nil {
		return
	}
	for _, s := range h.slots {
		if s != nil && s.client != nil {
			s.client.CloseIdleConnections()
		}
	}
	if h.client != nil && (len(h.slots) == 0 || h.slots[0] == nil || h.slots[0].client != h.client) {
		h.client.CloseIdleConnections()
	}
}

// selectHost picks the fastest live HTTP/2-capable Cloudflare media endpoint (kws{dc}.<domain>/api)
// by serving fresh cached hits immediately and racing up to 6 uncached candidates (including strided
// deeper domains so 172.67.x subnets race alongside 188.114.x entries).
func (h *h2MediaClient) selectHost(ctx context.Context, pool *domainPool, dc int) (host, base string, ok bool) {
	cands := pool.CandidatesForDC(dc)
	var pickedIdx []int
	seenIdx := make(map[int]bool, 6)
	addIdx := func(i int) {
		if i >= 0 && i < len(cands) && !seenIdx[i] && len(pickedIdx) < 6 {
			seenIdx[i] = true
			pickedIdx = append(pickedIdx, i)
		}
	}
	front := 4
	if len(cands) < front {
		front = len(cands)
	}
	for i := 0; i < front; i++ {
		addIdx(i)
	}
	if len(cands) > 4 {
		addIdx(len(cands) / 2)
		addIdx((len(cands) * 3) / 4)
	}

	now := time.Now()
	type probeCand struct {
		idx      int
		base     string
		candHost string
	}
	var toProbe []probeCand
	for _, i := range pickedIdx {
		if ctx.Err() != nil {
			return "", "", false
		}
		d := cands[i]
		candHost := fmt.Sprintf("kws%d.%s", dc, d)

		h.mu.RLock()
		st, has := h.preflight[candHost]
		h.mu.RUnlock()
		if has {
			if st.ok && now.Sub(st.checked) < h2PreflightCacheTTL {
				return candHost, d, true
			}
			if !st.ok && now.Sub(st.checked) < h2CooldownDuration {
				continue
			}
		}
		toProbe = append(toProbe, probeCand{idx: i, base: d, candHost: candHost})
	}
	if len(toProbe) == 0 {
		return "", "", false
	}

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type probeOut struct {
		cand  probeCand
		ok    bool
		latMs int64
	}
	resCh := make(chan probeOut, len(toProbe))
	legacy := h.useLegacyClient()

	for _, c := range toProbe {
		go func(pc probeCand) {
			pCtx, cancel := context.WithTimeout(raceCtx, 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			req, err := http.NewRequestWithContext(pCtx, http.MethodHead, "https://"+pc.candHost+"/api", nil)
			if err != nil {
				resCh <- probeOut{cand: pc}
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
			cl := h.client
			if !legacy && len(h.slots) > 0 {
				if s := h.slots[pc.idx%len(h.slots)]; s != nil && s.client != nil {
					cl = s.client
				}
			}
			resp, err := cl.Do(req)
			if err != nil {
				resCh <- probeOut{cand: pc}
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()

			validStatus := (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented
			latMs := time.Since(start).Milliseconds()
			resCh <- probeOut{
				cand:  pc,
				ok:    resp.ProtoMajor == 2 && validStatus,
				latMs: latMs,
			}
		}(c)
	}

	var best probeOut
	hasWinner := false
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	for received := 0; received < len(toProbe); {
		select {
		case <-ctx.Done():
			return "", "", false
		case out := <-resCh:
			received++
			h.markPreflight(out.cand.candHost, out.ok)
			if out.ok {
				if !hasWinner || out.latMs < best.latMs {
					best = out
					hasWinner = true
				}
				if best.latMs <= 180 {
					received = len(toProbe)
					break
				}
				if graceTimer == nil {
					graceTimer = time.NewTimer(180 * time.Millisecond)
					graceCh = graceTimer.C
				}
			}
		case <-graceCh:
			received = len(toProbe)
		}
	}

	if hasWinner {
		pool.MarkGood(dc, best.cand.base)
		return best.cand.candHost, best.cand.base, true
	}
	return "", "", false
}

func (h *h2MediaClient) markPreflight(host string, ok bool) {
	h.mu.Lock()
	h.preflight[host] = h2PreflightState{ok: ok, checked: time.Now()}
	h.mu.Unlock()
}

type h2TransportError struct {
	code int32
}

func (e h2TransportError) Error() string {
	return fmt.Sprintf("mtproto HTTP transport error %d", e.code)
}

func sanitizeCFRay(v string) string {
	const maxLen = 64
	if len(v) > maxLen {
		v = v[:maxLen]
	}
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 0x20 && c < 0x7F {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isUnencryptedMTProto(body []byte) bool {
	return len(body) >= 8 && binary.LittleEndian.Uint64(body[:8]) == 0
}

func readBodyWithStallTimeout(body io.ReadCloser, maxBytes int, stallTimeout time.Duration, cancelAttempt context.CancelFunc) ([]byte, bool, error) {
	if stallTimeout <= 0 {
		raw, err := io.ReadAll(io.LimitReader(body, int64(maxBytes+1)))
		return raw, false, err
	}

	var stalled atomic.Bool
	var lastProgress atomic.Int64
	lastProgress.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go func() {
		timer := time.NewTimer(stallTimeout)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
				idle := time.Since(time.Unix(0, lastProgress.Load()))
				if idle >= stallTimeout {
					stalled.Store(true)
					_ = body.Close()
					if cancelAttempt != nil {
						cancelAttempt()
					}
					return
				}
				wait := stallTimeout - idle
				if wait < time.Millisecond {
					wait = time.Millisecond
				}
				timer.Reset(wait)
			}
		}
	}()
	defer close(done)

	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	limit := maxBytes + 1
	for out.Len() < limit {
		want := len(buf)
		if rem := limit - out.Len(); rem < want {
			want = rem
		}
		n, rerr := body.Read(buf[:want])
		if n > 0 {
			lastProgress.Store(time.Now().UnixNano())
			out.Write(buf[:n])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return out.Bytes(), false, nil
			}
			if stalled.Load() {
				return out.Bytes(), true, fmt.Errorf("CF /api body read stalled for %s", stallTimeout)
			}
			return out.Bytes(), false, rerr
		}
	}
	return out.Bytes(), false, nil
}

func (h *h2MediaClient) postPacket(ctx context.Context, host string, body []byte, avoidSlot int, onSlot func(int), onSent func(), onReceiving func()) ([]byte, int, error) {
	timeout := h.timing.requestTimeout
	if timeout <= 0 {
		timeout = h2RequestTimeout
	}
	stallTimeout := h.timing.bodyStallTimeout
	if stallTimeout <= 0 {
		stallTimeout = h2BodyStallTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	slotIdx, slot := h.pickSlot(avoidSlot)
	cl := h.client
	if slot != nil {
		cl = slot.client
		slot.inflight.Add(1)
	}
	if onSlot != nil && slotIdx >= 0 {
		onSlot(slotIdx)
	}
	defer func() {
		if slot != nil {
			slot.inflight.Add(-1)
		}
	}()

	switchToBackupSlot := func(curClient *http.Client) {
		curClient.CloseIdleConnections()
		if slot != nil {
			slot.consecErrs.Add(1)
			slot.resetSeq.Add(1)
			slot.inflight.Add(-1)
			nextIdx, nextSlot := h.pickSlot(slotIdx)
			slotIdx, slot = nextIdx, nextSlot
			if slot != nil {
				cl = slot.client
				slot.inflight.Add(1)
			} else {
				cl = h.client
			}
			if onSlot != nil && slotIdx >= 0 {
				onSlot(slotIdx)
			}
		}
	}

	var sentOnce sync.Once
	var recvOnce sync.Once
	doAttempt := func(attemptCtx context.Context, useClient *http.Client) (*http.Response, bool, bool, bool, int64, error) {
		var reused atomic.Bool
		var wroteReq atomic.Bool
		var gotFirstByte atomic.Bool
		start := time.Now()
		var ttfbMs atomic.Int64
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					reused.Store(true)
				}
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					wroteReq.Store(true)
					if onSent != nil {
						sentOnce.Do(onSent)
					}
				}
			},
			GotFirstResponseByte: func() {
				gotFirstByte.Store(true)
				ttfbMs.CompareAndSwap(0, max(1, time.Since(start).Milliseconds()))
				if onReceiving != nil {
					recvOnce.Do(onReceiving)
				}
			},
		}
		tracedCtx := httptrace.WithClientTrace(attemptCtx, trace)
		req, err := http.NewRequestWithContext(tracedCtx, http.MethodPost, "https://"+host+"/api", bytes.NewReader(body))
		if err != nil {
			return nil, false, false, false, 0, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
		resp, err := useClient.Do(req)
		dur := ttfbMs.Load()
		if dur <= 0 {
			dur = max(1, time.Since(start).Milliseconds())
		}
		return resp, reused.Load(), wroteReq.Load(), gotFirstByte.Load(), dur, err
	}

	isUnenc := isUnencryptedMTProto(body)
	for attempt := 0; attempt < 2; attempt++ {
		attemptCtx, attemptCancel := context.WithCancel(reqCtx)
		resp, reused, wroteReq, gotFirstByte, durMs, err := doAttempt(attemptCtx, cl)
		if err != nil {
			attemptCancel()
			canRetry := attempt == 0 && !isUnenc && ctx.Err() == nil && reqCtx.Err() == nil &&
				((slot != nil && (reused || !gotFirstByte)) || (slot == nil && (reused || !wroteReq)))
			if canRetry {
				switchToBackupSlot(cl)
				continue
			}
			if slot != nil && ctx.Err() == nil && !errors.Is(reqCtx.Err(), context.Canceled) {
				slot.consecErrs.Add(1)
			}
			return nil, slotIdx, err
		}

		if onReceiving != nil {
			recvOnce.Do(onReceiving)
		}

		if resp.StatusCode == 403 || resp.StatusCode == 404 || resp.StatusCode == 429 || resp.StatusCode == 444 {
			ray := sanitizeCFRay(resp.Header.Get("cf-ray"))
			status := resp.StatusCode
			cfMitigated := strings.TrimSpace(resp.Header.Get("cf-mitigated")) != ""
			_ = resp.Body.Close()
			attemptCancel()
			if cfMitigated {
				// Genuine Cloudflare WAF/bot challenge on this edge/domain: fail over to another slot/domain
				// instead of poisoning the MTProto client with a fake transport error.
				if slot != nil && ctx.Err() == nil && !errors.Is(reqCtx.Err(), context.Canceled) {
					slot.consecErrs.Add(1)
				}
				if attempt == 0 && !isUnenc && ctx.Err() == nil && reqCtx.Err() == nil {
					switchToBackupSlot(cl)
					continue
				}
				return nil, slotIdx, fmt.Errorf("CF /api WAF challenge HTTP %d (ray=%s)", status, ray)
			}
			// Telegram MTProto-over-HTTP transport error (-404 AUTH_KEY_NOT_FOUND on 24h PFS temp key expiry,
			// -429 flood, -403/-444): forward immediately as 4-byte little-endian int32 without retrying,
			// without penalizing the healthy H2 slot, and without cooling down the Cloudflare domain.
			return nil, slotIdx, h2TransportError{code: -int32(status)}
		}
		if resp.StatusCode != http.StatusOK {
			ray := sanitizeCFRay(resp.Header.Get("cf-ray"))
			status := resp.StatusCode
			_ = resp.Body.Close()
			attemptCancel()
			if slot != nil && ctx.Err() == nil && !errors.Is(reqCtx.Err(), context.Canceled) {
				slot.consecErrs.Add(1)
			}
			return nil, slotIdx, fmt.Errorf("CF /api HTTP %d (ray=%s)", status, ray)
		}
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
			_ = resp.Body.Close()
			attemptCancel()
			return nil, slotIdx, errors.New("CF /api returned HTML instead of MTProto")
		}

		bodyReadStart := time.Now()
		raw, bodyStalled, err := readBodyWithStallTimeout(resp.Body, h2MaxPacketBytes, stallTimeout, attemptCancel)
		_ = resp.Body.Close()
		attemptCancel()
		if err != nil {
			canRetry := attempt == 0 && !isUnenc && ctx.Err() == nil && reqCtx.Err() == nil &&
				((slot != nil && (bodyStalled || reused)) || (slot == nil && reused))
			if canRetry {
				switchToBackupSlot(cl)
				continue
			}
			if slot != nil && ctx.Err() == nil && !errors.Is(reqCtx.Err(), context.Canceled) {
				slot.consecErrs.Add(1)
			}
			return nil, slotIdx, err
		}
		if len(raw) > h2MaxPacketBytes {
			return nil, slotIdx, errors.New("CF /api response exceeded max packet size")
		}
		if resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength {
			return nil, slotIdx, fmt.Errorf("incomplete H2 response body (%d != %d)", len(raw), resp.ContentLength)
		}
		if len(raw)%4 != 0 {
			return nil, slotIdx, fmt.Errorf("CF /api response unaligned (%d bytes)", len(raw))
		}
		if len(raw) == 4 {
			code := int32(binary.LittleEndian.Uint32(raw))
			if code < 0 {
				return nil, slotIdx, h2TransportError{code: code}
			}
		}
		if slot != nil {
			slot.consecErrs.Store(0)
			var kbps int64
			if len(raw) >= 48*1024 {
				bodyMs := max(int64(1), time.Since(bodyReadStart).Milliseconds())
				kbps = min(int64(100000), int64(len(raw))/bodyMs)
			}
			if !reused {
				// Seed EWMA fresh from the new TCP connection so expired sockets never carry stale ratings.
				slot.ewmaMs.Store(durMs)
				slot.ewmaKBps.Store(kbps)
			} else {
				if kbps > 0 {
					if old := slot.ewmaKBps.Load(); old <= 0 {
						slot.ewmaKBps.Store(kbps)
					} else {
						slot.ewmaKBps.Store((old*3 + kbps) / 4)
					}
				}
				if old := slot.ewmaMs.Load(); old <= 0 {
					slot.ewmaMs.Store(durMs)
				} else {
					slot.ewmaMs.Store((old*3 + durMs) / 4)
				}
			}
			h.maybeRotateSlowSlot(slotIdx, slot)
		}
		return raw, slotIdx, nil
	}
	return nil, slotIdx, errors.New("CF /api request failed after retry")
}

// readMTProtoPacket reads and decrypts one complete framed MTProto packet from client,
// stripping Padded Intermediate (0xdd) random padding so the payload is valid for raw POST /api.
func readMTProtoPacket(r io.Reader, dec cipher.Stream, proto uint32) ([]byte, error) {
	readPlain := func(buf []byte) error {
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		dec.XORKeyStream(buf, buf)
		return nil
	}

	var length int
	switch proto {
	case protoTagAbridged:
		var b1 [1]byte
		if err := readPlain(b1[:]); err != nil {
			return nil, err
		}
		words := int(b1[0] & 0x7F)
		if words == 0x7F {
			var b3 [3]byte
			if err := readPlain(b3[:]); err != nil {
				return nil, err
			}
			words = int(b3[0]) | int(b3[1])<<8 | int(b3[2])<<16
		}
		length = words * 4
	case protoTagIntermediate, protoTagPadded:
		var b4 [4]byte
		if err := readPlain(b4[:]); err != nil {
			return nil, err
		}
		length = int(binary.LittleEndian.Uint32(b4[:]) & 0x7FFFFFFF)
	default:
		return nil, fmt.Errorf("unsupported MTProto tag 0x%08x", proto)
	}

	maxAllowed := h2MaxPacketBytes
	if proto == protoTagPadded {
		maxAllowed += h2MaxPlainPadding
	}
	if length < 24 || length > maxAllowed {
		return nil, fmt.Errorf("MTProto packet length out of range: %d", length)
	}

	body := make([]byte, length)
	if err := readPlain(body); err != nil {
		return nil, err
	}

	if proto == protoTagPadded {
		var pktLen, maxPad int
		if binary.LittleEndian.Uint64(body[:8]) == 0 {
			// Unencrypted MTProto message: auth_key_id(8)=0 + msg_id(8) + msg_data_len(4) + data
			pktLen = 20 + int(binary.LittleEndian.Uint32(body[16:20]))
			maxPad = h2MaxPlainPadding
		} else {
			// Encrypted MTProto 2.0 message: auth_key_id(8) + msg_key(16) + AES-IGE blocks (16*k)
			pktLen = 24 + ((length-24)/16)*16
			maxPad = 15
		}
		pad := length - pktLen
		if pktLen < 24 || pktLen > length || pad > maxPad {
			return nil, fmt.Errorf("invalid padded MTProto packet (frame=%d pkt=%d pad=%d)", length, pktLen, pad)
		}
		body = body[:pktLen]
	}

	if len(body)%4 != 0 || len(body) > h2MaxPacketBytes {
		return nil, fmt.Errorf("unaligned MTProto packet (%d bytes)", len(body))
	}
	return body, nil
}

// encodeMTProtoReply frames a raw MTProto response body back into the client's chosen transport.
func encodeMTProtoReply(body []byte, proto uint32) ([]byte, error) {
	if len(body) == 0 || len(body)%4 != 0 || len(body) > h2MaxPacketBytes {
		return nil, fmt.Errorf("invalid MTProto reply length: %d", len(body))
	}
	switch proto {
	case protoTagAbridged:
		words := len(body) / 4
		if words < 0x7F {
			out := make([]byte, 1+len(body))
			out[0] = byte(words)
			copy(out[1:], body)
			return out, nil
		}
		out := make([]byte, 4+len(body))
		out[0] = 0x7F
		out[1] = byte(words)
		out[2] = byte(words >> 8)
		out[3] = byte(words >> 16)
		copy(out[4:], body)
		return out, nil
	case protoTagIntermediate:
		out := make([]byte, 4+len(body))
		binary.LittleEndian.PutUint32(out[:4], uint32(len(body)))
		copy(out[4:], body)
		return out, nil
	case protoTagPadded:
		var rb [1]byte
		_, _ = rand.Read(rb[:])
		padLen := int(rb[0] & 3) // 0..3 random padding bytes
		out := make([]byte, 4+len(body)+padLen)
		binary.LittleEndian.PutUint32(out[:4], uint32(len(body)+padLen))
		copy(out[4:4+len(body)], body)
		if padLen > 0 {
			_, _ = rand.Read(out[4+len(body):])
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported MTProto tag 0x%08x", proto)
	}
}

type h2ReplayPacket struct {
	seq           uint64
	sentAt        time.Time
	body          []byte
	attempts      int
	lastAttemptAt time.Time
	pendingReplay *h2InFlight
	originals     map[*h2InFlight]struct{}
	lastSlot      int
	retired       bool
	replyID       [24]byte
	hasReplyID    bool
}

func (p *h2ReplayPacket) replayed() bool {
	return !p.lastAttemptAt.IsZero() || p.attempts > 0
}

type h2InFlight struct {
	bodyLen   int
	isReplay  bool
	packet    *h2ReplayPacket
	slotIdx   atomic.Int32
	startedAt time.Time
	sentAt    time.Time
	receiving bool
	rotated   bool
	cancel    context.CancelFunc
}

func (req *h2InFlight) waitAnchor() time.Time {
	if !req.sentAt.IsZero() {
		return req.sentAt
	}
	return req.startedAt
}

type h2Channel struct {
	bridge *Bridge
	h2     *h2MediaClient
	lane   *h2Lane
	host   string
	base   string
	client net.Conn
	cctx   *cryptoCtx
	proto  uint32
	timing h2TimingConfig

	ctx    context.Context
	cancel context.CancelFunc

	mu             sync.Mutex
	writeMu        sync.Mutex
	capCond        *sync.Cond
	closed         bool
	transportErr   int32
	hasTransErr    bool
	upstreamFailed bool

	nextSeq       uint64
	pending       map[*h2InFlight]struct{}
	replayPending map[*h2InFlight]struct{}
	pendingBytes  int
	replyBytes    int
	delivering    bool
	lastProgress  time.Time

	waitPhase string // "", "channel-capacity", "lane-capacity"
	waitBytes int

	replayKey     [8]byte
	hasReplayKey  bool
	replayHistory []*h2ReplayPacket

	replyCh chan []byte
	wakeCh  chan struct{}
	wg      sync.WaitGroup
}

func newH2Channel(parent context.Context, b *Bridge, host, base string, client net.Conn, cctx *cryptoCtx, proto uint32) *h2Channel {
	ctx, cancel := context.WithCancel(parent)
	ch := &h2Channel{
		bridge:        b,
		h2:            b.h2,
		lane:          b.h2.laneFor(host),
		host:          host,
		base:          base,
		client:        client,
		cctx:          cctx,
		proto:         proto,
		timing:        b.h2.timing,
		ctx:           ctx,
		cancel:        cancel,
		pending:       make(map[*h2InFlight]struct{}, h2MaxChannelRequests),
		replayPending: make(map[*h2InFlight]struct{}, h2MaxChannelReplays),
		lastProgress:  time.Now(),
		replyCh:       make(chan []byte, h2ReplyQueueCap),
		wakeCh:        make(chan struct{}, 1),
	}
	ch.capCond = sync.NewCond(&ch.mu)
	return ch
}

func (ch *h2Channel) hasCapacityLocked(n int) bool {
	return len(ch.pending) < h2MaxChannelRequests && ch.pendingBytes+n <= h2MaxChannelBytes
}

func (ch *h2Channel) nativeBackpressureLocked() bool {
	return ch.replyBytes > 0 || ch.delivering
}

func (ch *h2Channel) wakeReceiverLocked() {
	if !ch.closed && len(ch.pending) == 0 && !ch.nativeBackpressureLocked() {
		select {
		case ch.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (ch *h2Channel) signalWake() {
	select {
	case ch.wakeCh <- struct{}{}:
	default:
	}
}

func (ch *h2Channel) failLocked(transCode int32, hasTrans, upstreamFail bool) {
	if ch.closed {
		return
	}
	ch.closed = true
	if hasTrans {
		ch.transportErr = transCode
		ch.hasTransErr = true
	}
	if upstreamFail {
		ch.upstreamFailed = true
	}
	ch.capCond.Broadcast()
	ch.cancel()
	ch.signalWake()
}

func (ch *h2Channel) rememberPacketLocked(body []byte, now time.Time) *h2ReplayPacket {
	if len(body) < 8 || len(body) > h2ReplayHistoryBytes {
		return nil
	}
	var key [8]byte
	copy(key[:], body[:8])
	if key == ([8]byte{}) {
		return nil // unencrypted MTProto handshake packets are never queued on server
	}
	if !ch.hasReplayKey || ch.replayKey != key {
		ch.replayHistory = ch.replayHistory[:0]
		ch.replayKey = key
		ch.hasReplayKey = true
	}
	for _, entry := range ch.replayHistory {
		if bytes.Equal(entry.body, body) {
			return entry
		}
	}
	pkt := &h2ReplayPacket{
		seq:       ch.nextSeq,
		sentAt:    now,
		body:      body,
		originals: make(map[*h2InFlight]struct{}, 2),
		lastSlot:  -1,
	}
	ch.replayHistory = append(ch.replayHistory, pkt)
	return pkt
}

func (ch *h2Channel) trimHistoryLocked(now time.Time) {
	retainedBytes := 0
	for _, e := range ch.replayHistory {
		retainedBytes += len(e.body)
	}
	for len(ch.replayHistory) > h2ReplayHistoryMax || retainedBytes > h2ReplayHistoryBytes {
		victimIdx := 0
		for i, e := range ch.replayHistory {
			keepRetired := e.retired && e.attempts < h2ReplayMaxAttempts && now.Sub(e.sentAt) <= ch.timing.replayMaxAge
			if len(e.originals) == 0 && !keepRetired {
				victimIdx = i
				break
			}
		}
		retainedBytes -= len(ch.replayHistory[victimIdx].body)
		ch.replayHistory = append(ch.replayHistory[:victimIdx], ch.replayHistory[victimIdx+1:]...)
	}
}

func (ch *h2Channel) overdueOriginalLocked(entry *h2ReplayPacket, now time.Time) bool {
	if entry.retired {
		return true
	}
	for req := range entry.originals {
		if !req.rotated && !req.receiving && now.Sub(req.waitAnchor()) >= ch.timing.replayOverdue {
			return true
		}
	}
	return false
}

func (ch *h2Channel) replayLimitLocked(entry *h2ReplayPacket) int {
	isLatest := len(ch.replayHistory) > 0 && ch.replayHistory[len(ch.replayHistory)-1] == entry
	if len(entry.originals) > 0 || entry.retired || isLatest {
		return h2ReplayMaxAttempts
	}
	return 0
}

func (ch *h2Channel) replayEligibleLocked(entry *h2ReplayPacket, now time.Time) bool {
	age := now.Sub(entry.sentAt)
	if age < 0 || age > ch.timing.replayMaxAge {
		return false
	}
	if entry.attempts >= ch.replayLimitLocked(entry) {
		return false
	}
	if ch.nativeBackpressureLocked() {
		return false
	}
	for req := range entry.originals {
		if req.receiving {
			return false
		}
	}
	if entry.pendingReplay != nil && entry.pendingReplay.receiving {
		return false
	}
	if entry.replayed() && now.Sub(entry.lastAttemptAt) < ch.timing.replayRetryBackoff {
		return false
	}
	if ch.overdueOriginalLocked(entry, now) {
		return true
	}
	isLatest := len(ch.replayHistory) > 0 && ch.replayHistory[len(ch.replayHistory)-1] == entry
	if !isLatest {
		return false
	}
	for req := range ch.pending {
		if req != entry.pendingReplay {
			return false
		}
	}
	if entry.replayed() && now.Sub(ch.lastProgress) < ch.timing.replayIdleWait {
		return false
	}
	return true
}

func (ch *h2Channel) capacityCandidateLocked(now time.Time) (*h2InFlight, *h2ReplayPacket) {
	cands := make([]*h2InFlight, 0, len(ch.pending))
	for req := range ch.pending {
		if req.rotated || req.receiving || now.Sub(req.waitAnchor()) < ch.timing.replayOverdue {
			continue
		}
		cands = append(cands, req)
	}
	if len(cands) == 0 {
		return nil, nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].isReplay != cands[j].isReplay {
			return cands[i].isReplay // rotate replays before originals
		}
		return cands[i].waitAnchor().Before(cands[j].waitAnchor())
	})
	for _, req := range cands {
		if req.isReplay {
			return req, nil
		}
		if req.packet != nil && now.Sub(req.packet.sentAt) <= ch.timing.replayMaxAge {
			return req, req.packet
		}
	}
	return nil, nil
}

func (ch *h2Channel) makeUploadRoom(now time.Time) {
	ch.mu.Lock()
	if ch.closed || ch.waitPhase == "" {
		ch.mu.Unlock()
		return
	}
	phase := ch.waitPhase
	needBytes := ch.waitBytes
	if phase == "channel-capacity" && ch.hasCapacityLocked(needBytes) {
		ch.mu.Unlock()
		return
	}
	ch.mu.Unlock()

	if phase == "lane-capacity" && ch.lane.hasCapacity(needBytes) {
		return
	}

	var targets []*h2Channel
	if phase == "channel-capacity" {
		targets = []*h2Channel{ch}
	} else {
		targets = ch.lane.snapshotChannels()
	}

	for _, target := range targets {
		target.mu.Lock()
		req, entry := target.capacityCandidateLocked(now)
		if req == nil {
			target.mu.Unlock()
			continue
		}
		req.rotated = true
		req.sentAt = time.Time{}
		if entry != nil {
			entry.retired = true
		}
		cancelFn := req.cancel
		target.mu.Unlock()

		if cancelFn != nil {
			cancelFn()
		}
		ch.h2.rotations.Add(1)
		return
	}
}

func (ch *h2Channel) sendPacket(body []byte, isReplay bool, replayEntry *h2ReplayPacket) bool {
	n := len(body)

	// 1. Reserve per-channel capacity (blocking for originals, non-blocking for replays)
	ch.mu.Lock()
	if ch.closed {
		ch.mu.Unlock()
		return false
	}
	if !ch.hasCapacityLocked(n) {
		if isReplay {
			ch.mu.Unlock()
			return false
		}
		ch.waitPhase = "channel-capacity"
		ch.waitBytes = n
		ch.signalWake()
		for !ch.closed && !ch.hasCapacityLocked(n) {
			ch.capCond.Wait()
		}
		ch.waitPhase = ""
		ch.waitBytes = 0
		if ch.closed {
			ch.mu.Unlock()
			return false
		}
	}
	ch.mu.Unlock()

	// 2. Reserve per-host lane capacity
	if isReplay {
		if !ch.lane.tryReserve(n) {
			return false
		}
	} else {
		ok := ch.lane.reserve(ch.ctx, n, func(waiting bool) {
			ch.mu.Lock()
			if waiting {
				ch.waitPhase = "lane-capacity"
				ch.waitBytes = n
				ch.signalWake()
			} else if ch.waitPhase == "lane-capacity" {
				ch.waitPhase = ""
				ch.waitBytes = 0
			}
			ch.mu.Unlock()
		})
		if !ok {
			return false
		}
	}

	// 3. Re-validate channel & replay eligibility under lock, then launch H2 stream goroutine
	now := time.Now()
	ch.mu.Lock()
	if ch.closed || (isReplay && !ch.hasCapacityLocked(n)) {
		ch.mu.Unlock()
		ch.lane.release(n)
		return false
	}
	if isReplay && (replayEntry == nil || replayEntry.pendingReplay != nil || !ch.replayEligibleLocked(replayEntry, now)) {
		ch.mu.Unlock()
		ch.lane.release(n)
		return false
	}

	ch.nextSeq++
	pkt := replayEntry
	if !isReplay {
		pkt = ch.rememberPacketLocked(body, now)
	}

	avoidSlot := -1
	if isReplay && replayEntry != nil {
		for orig := range replayEntry.originals {
			if s := int(orig.slotIdx.Load()); s >= 0 {
				avoidSlot = s
				break
			}
		}
		if avoidSlot < 0 && replayEntry.lastSlot >= 0 {
			avoidSlot = replayEntry.lastSlot
		}
	}

	reqCtx, reqCancel := context.WithCancel(ch.ctx)
	inf := &h2InFlight{
		bodyLen:   n,
		isReplay:  isReplay,
		packet:    pkt,
		startedAt: now,
		cancel:    reqCancel,
	}
	inf.slotIdx.Store(-1)
	ch.pending[inf] = struct{}{}
	ch.pendingBytes += n
	if isReplay {
		ch.replayPending[inf] = struct{}{}
		pkt.attempts++
		pkt.lastAttemptAt = now
		pkt.pendingReplay = inf
		ch.h2.replays.Add(1)
	} else if pkt != nil {
		pkt.originals[inf] = struct{}{}
		ch.trimHistoryLocked(now)
	}
	ch.h2.requests.Add(1)
	ch.wg.Add(1)
	ch.mu.Unlock()

	go ch.runRequest(reqCtx, inf, body, avoidSlot)
	return true
}

func (ch *h2Channel) runRequest(reqCtx context.Context, inf *h2InFlight, body []byte, avoidSlot int) {
	defer ch.wg.Done()
	defer inf.cancel()
	defer ch.finishRequest(inf)

	onSlot := func(idx int) {
		if idx < 0 {
			return
		}
		inf.slotIdx.Store(int32(idx))
		if inf.packet != nil {
			ch.mu.Lock()
			inf.packet.lastSlot = idx
			ch.mu.Unlock()
		}
	}
	onSent := func() {
		ch.mu.Lock()
		if !inf.rotated {
			inf.sentAt = time.Now()
		}
		ch.mu.Unlock()
	}
	onReceiving := func() {
		ch.mu.Lock()
		inf.receiving = true
		ch.lastProgress = time.Now()
		ch.mu.Unlock()
	}

	respBody, usedSlot, err := ch.h2.postPacket(reqCtx, ch.host, body, avoidSlot, onSlot, onSent, onReceiving)
	onSlot(usedSlot)
	if err != nil {
		ch.mu.Lock()
		rotated := inf.rotated
		closed := ch.closed
		ch.mu.Unlock()
		if rotated || closed || errors.Is(reqCtx.Err(), context.Canceled) {
			return
		}
		var te h2TransportError
		if errors.As(err, &te) {
			ch.mu.Lock()
			ch.failLocked(te.code, true, false)
			ch.mu.Unlock()
			return
		}
		ch.h2.errCount.Add(1)
		log.Printf("[tgbridge] H2 %s ошибка запроса (replay=%v): %v", ch.host, inf.isReplay, err)
		ch.mu.Lock()
		ch.failLocked(0, false, true)
		ch.mu.Unlock()
		return
	}

	now := time.Now()
	ch.mu.Lock()
	ch.lastProgress = now
	if len(respBody) == 0 || ch.closed {
		ch.mu.Unlock()
		return
	}
	if inf.packet != nil {
		var hdr [24]byte
		nCopy := len(respBody)
		if nCopy > 24 {
			nCopy = 24
		}
		copy(hdr[:nCopy], respBody[:nCopy])
		if !inf.packet.hasReplyID || hdr != inf.packet.replyID {
			inf.packet.replyID = hdr
			inf.packet.hasReplyID = true
			inf.packet.attempts = 0
			// A large (>4KB) new reply on a media DC is guaranteed to be a real queued photo/video chunk
			// (never an ACK/bad_msg_notification), so clear backoff to drain back-to-back queued chunks in 0ms!
			if len(respBody) > 4096 {
				inf.packet.lastAttemptAt = time.Time{}
			}
		}
	}
	if ch.replyBytes+len(respBody) > h2MaxChannelBytes {
		ch.failLocked(0, false, false)
		ch.mu.Unlock()
		return
	}
	ch.replyBytes += len(respBody)
	ch.mu.Unlock()

	select {
	case ch.replyCh <- respBody:
	case <-ch.ctx.Done():
	}
}

func (ch *h2Channel) finishRequest(inf *h2InFlight) {
	ch.mu.Lock()
	if _, ok := ch.pending[inf]; !ok {
		ch.mu.Unlock()
		return
	}
	delete(ch.pending, inf)
	delete(ch.replayPending, inf)
	ch.pendingBytes -= inf.bodyLen
	if ch.pendingBytes < 0 {
		ch.pendingBytes = 0
	}
	if inf.packet != nil {
		delete(inf.packet.originals, inf)
		if inf.packet.pendingReplay == inf {
			inf.packet.pendingReplay = nil
		}
	}
	ch.capCond.Broadcast()
	ch.wakeReceiverLocked()
	ch.mu.Unlock()

	ch.lane.release(inf.bodyLen)
}

func (ch *h2Channel) writeClientFrame(rawPayload []byte) error {
	framed, err := encodeMTProtoReply(rawPayload, ch.proto)
	if err != nil {
		return err
	}
	ch.writeMu.Lock()
	defer ch.writeMu.Unlock()
	ch.cctx.cltEnc.XORKeyStream(framed, framed) // in-place zero-extra-alloc encryption
	_ = ch.client.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, werr := ch.client.Write(framed)
	_ = ch.client.SetWriteDeadline(time.Time{})
	if werr == nil {
		ch.bridge.bytesDown.Add(uint64(len(framed)))
	}
	return werr
}

func (ch *h2Channel) writeLoop(writeDone chan struct{}) {
	defer ch.wg.Done()
	defer close(writeDone)
	for {
		select {
		case <-ch.ctx.Done():
			return
		case raw := <-ch.replyCh:
			ch.mu.Lock()
			ch.replyBytes -= len(raw)
			if ch.replyBytes < 0 {
				ch.replyBytes = 0
			}
			ch.delivering = true
			ch.mu.Unlock()

			werr := ch.writeClientFrame(raw)

			ch.mu.Lock()
			ch.delivering = false
			if werr != nil {
				ch.failLocked(0, false, false)
			} else {
				ch.lastProgress = time.Now()
				ch.wakeReceiverLocked()
			}
			ch.mu.Unlock()
			if werr != nil {
				return
			}
		}
	}
}

func (ch *h2Channel) recoverLoop() {
	defer ch.wg.Done()
	tickDur := ch.timing.replayCheckTick
	if tickDur <= 0 {
		tickDur = 250 * time.Millisecond
	}
	ticker := time.NewTicker(tickDur)
	defer ticker.Stop()

	for {
		select {
		case <-ch.ctx.Done():
			return
		case <-ch.wakeCh:
		case <-ticker.C:
		}

		now := time.Now()
		ch.makeUploadRoom(now)

		ch.mu.Lock()
		if ch.closed || ch.nativeBackpressureLocked() {
			ch.mu.Unlock()
			continue
		}

		// Prioritize overdue originals first (ascending seq), then newest packet for idle server-queue drain
		type cand struct {
			entry   *h2ReplayPacket
			overdue bool
		}
		cands := make([]cand, 0, len(ch.replayHistory))
		for _, e := range ch.replayHistory {
			if ch.replayEligibleLocked(e, now) {
				cands = append(cands, cand{entry: e, overdue: ch.overdueOriginalLocked(e, now)})
			}
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].overdue != cands[j].overdue {
				return cands[i].overdue
			}
			if cands[i].overdue {
				return cands[i].entry.seq < cands[j].entry.seq
			}
			return cands[i].entry.seq > cands[j].entry.seq
		})

		var chosen *h2ReplayPacket
		var toCancel *h2InFlight
		for _, c := range cands {
			entry := c.entry
			replace := entry.pendingReplay
			if replace == nil && len(ch.replayPending) >= h2MaxChannelReplays {
				for rp := range ch.replayPending {
					if !rp.receiving {
						replace = rp
						break
					}
				}
				if replace == nil {
					continue
				}
			}
			if replace != nil {
				if replace.rotated || replace.receiving || now.Sub(replace.waitAnchor()) < ch.timing.replaySlotRotate {
					continue
				}
				replace.rotated = true
				delete(ch.replayPending, replace)
				if replace.packet != nil && replace.packet.pendingReplay == replace {
					replace.packet.pendingReplay = nil
				}
				toCancel = replace
			}
			chosen = entry
			break
		}
		ch.mu.Unlock()

		if toCancel != nil && toCancel.cancel != nil {
			toCancel.cancel()
			ch.h2.rotations.Add(1)
		}
		if chosen != nil {
			ch.sendPacket(chosen.body, true, chosen)
		}
	}
}

// bridgeH2Media relays a Telegram media TCP connection over parallel HTTP/2 POST /api streams
// with full MTProto server-queue drain, 3s overdue-header hedging, and capacity rotation.
func (b *Bridge) bridgeH2Media(ctx context.Context, client net.Conn, host, base string, cctx *cryptoCtx, proto uint32) {
	ch := newH2Channel(ctx, b, host, base, client, cctx, proto)
	ch.lane.register(ch)
	defer ch.lane.unregister(ch)

	// Unblock readMTProtoPacket promptly whenever channel context cancels;
	// preserve the socket briefly when a 4-byte MTProto transport error still needs to be sent.
	stopClose := context.AfterFunc(ch.ctx, func() {
		ch.mu.Lock()
		ch.capCond.Broadcast()
		hasErr := ch.hasTransErr
		ch.mu.Unlock()
		if hasErr {
			_ = client.SetReadDeadline(time.Now())
		} else {
			_ = client.Close()
		}
	})
	defer stopClose()

	writeDone := make(chan struct{})
	ch.wg.Add(2)
	go ch.writeLoop(writeDone)
	go ch.recoverLoop()

	for {
		pkt, err := readMTProtoPacket(client, cctx.cltDec, proto)
		if err != nil {
			break
		}
		b.bytesUp.Add(uint64(len(pkt)))
		if !ch.sendPacket(pkt, false, nil) {
			break
		}
	}

	ch.mu.Lock()
	ch.failLocked(0, false, false)
	transCode := ch.transportErr
	hasTrans := ch.hasTransErr
	upFail := ch.upstreamFailed
	ch.mu.Unlock()

	// Wait for writeLoop to exit before emitting final transport error frame so AES-CTR state & wire order stay exact.
	<-writeDone
	if hasTrans {
		var codeBuf [4]byte
		binary.LittleEndian.PutUint32(codeBuf[:], uint32(transCode))
		_ = ch.writeClientFrame(codeBuf[:])
		if tc, ok := client.(*net.TCPConn); ok {
			// Send clean TCP FIN after the 4-byte MTProto error and drain unread pipelined bytes
			// so Windows Winsock never sends TCP RST that could wipe -404 before Telegram reads it.
			_ = tc.CloseWrite()
			_ = tc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			_, _ = io.Copy(io.Discard, io.LimitReader(tc, 64*1024))
		}
	}
	_ = client.Close()
	ch.wg.Wait()

	if upFail {
		b.h2.markPreflight(host, false)
		if base != "" {
			b.pool.MarkBad(base, h2CooldownDuration)
		}
	}
}
