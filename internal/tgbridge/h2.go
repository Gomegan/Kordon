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
	h2MaxChannelRequests = 8
	h2MaxChannelBytes    = 8 * 1024 * 1024
	h2MaxLaneRequests    = 64
	h2MaxLaneBytes       = 32 * 1024 * 1024
	h2ReplyQueueCap      = 16

	h2PreflightCacheTTL = 5 * time.Minute
	h2CooldownDuration  = 30 * time.Second
	h2RequestTimeout    = 65 * time.Second

	h2ReplayHistoryMax   = 16
	h2ReplayHistoryBytes = 64 * 1024
	h2MaxChannelReplays  = 2
	h2ReplayMaxAttempts  = 3
)

type h2TimingConfig struct {
	requestTimeout     time.Duration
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
		replayIdleWait:     1000 * time.Millisecond,
		replayOverdue:      3000 * time.Millisecond,
		replayCheckTick:    250 * time.Millisecond,
		replayMaxAge:       30 * time.Second,
		replaySlotRotate:   30 * time.Second,
		replayRetryBackoff: 2000 * time.Millisecond,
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

// h2MediaClient multiplexes Telegram media-DC MTProto packets over persistent HTTP/2 TLS 1.3
// connections to https://kws{dc}.<cf-domain>/api using Flowseal/tg-ws-proxy's full MTProto-over-H2
// replay & server-queue drain protocol (eliminating 15-30s stalls when Telegram queues media chunks).
type h2MediaClient struct {
	client *http.Client
	timing h2TimingConfig

	mu        sync.RWMutex
	preflight map[string]h2PreflightState
	lanes     map[string]*h2Lane

	requests  atomic.Uint64
	replays   atomic.Uint64
	rotations atomic.Uint64
	errCount  atomic.Uint64
}

func newH2MediaClient(resolver *dns.Resolver) *h2MediaClient {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     50 * time.Second, // strictly below Cloudflare's 100s idle drop
		TLSHandshakeTimeout: 5 * time.Second,
		TLSClientConfig:     tgBridgeTLSConfig("", []string{"h2", "http/1.1"}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return dialer.DialContext(ctx, "tcp4", addr)
			}
			dialTarget := addr
			if resolver != nil && net.ParseIP(host) == nil {
				if res, rerr := resolver.Resolve(ctx, host, false); rerr == nil && len(res.IPs) > 0 {
					for _, ip := range res.IPs {
						if v4 := ip.To4(); v4 != nil {
							dialTarget = net.JoinHostPort(v4.String(), port)
							break
						}
					}
				}
			}
			conn, err := dialer.DialContext(ctx, "tcp4", dialTarget)
			if err == nil {
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.SetNoDelay(true)
					_ = tc.SetReadBuffer(256 * 1024)
					_ = tc.SetWriteBuffer(256 * 1024)
				}
			}
			return conn, err
		},
	}
	return &h2MediaClient{
		client:    &http.Client{Transport: tr},
		timing:    defaultH2Timing(),
		preflight: make(map[string]h2PreflightState, 16),
		lanes:     make(map[string]*h2Lane, 8),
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
	if h != nil && h.client != nil {
		h.client.CloseIdleConnections()
	}
}

// selectHost picks a live HTTP/2-capable Cloudflare media endpoint (kws{dc}.<domain>/api).
func (h *h2MediaClient) selectHost(ctx context.Context, pool *domainPool, dc int) (host, base string, ok bool) {
	cands := pool.CandidatesForDC(dc)
	limit := 4
	if len(cands) < limit {
		limit = len(cands)
	}
	now := time.Now()
	for i := 0; i < limit; i++ {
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

		// Fast HEAD preflight verifying HTTP/2 negotiation on /api
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(pCtx, http.MethodHead, "https://"+candHost+"/api", nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
		resp, err := h.client.Do(req)
		cancel()
		if err != nil {
			h.markPreflight(candHost, false)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		validStatus := (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented
		if resp.ProtoMajor == 2 && validStatus {
			h.markPreflight(candHost, true)
			pool.MarkGood(dc, d)
			return candHost, d, true
		}
		h.markPreflight(candHost, false)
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

func (h *h2MediaClient) postPacket(ctx context.Context, host string, body []byte, onSent func(), onReceiving func()) ([]byte, error) {
	timeout := h.timing.requestTimeout
	if timeout <= 0 {
		timeout = h2RequestTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var sentOnce sync.Once
	var recvOnce sync.Once
	doAttempt := func() (*http.Response, bool, error) {
		var reused atomic.Bool
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					reused.Store(true)
				}
			},
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil && onSent != nil {
					sentOnce.Do(onSent)
				}
			},
			GotFirstResponseByte: func() {
				if onReceiving != nil {
					recvOnce.Do(onReceiving)
				}
			},
		}
		attemptCtx := httptrace.WithClientTrace(reqCtx, trace)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, "https://"+host+"/api", bytes.NewReader(body))
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
		resp, err := h.client.Do(req)
		return resp, reused.Load(), err
	}

	resp, reused, err := doAttempt()
	if err != nil && reused && ctx.Err() == nil && reqCtx.Err() == nil {
		// Stale idle HTTP/2 TCP socket dropped by Cloudflare/ISP NAT (wsarecv); evict pool & retry once cleanly.
		h.client.CloseIdleConnections()
		resp, _, err = doAttempt()
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if onReceiving != nil {
		recvOnce.Do(onReceiving)
	}

	if resp.StatusCode == 403 || resp.StatusCode == 404 || resp.StatusCode == 429 || resp.StatusCode == 444 {
		return nil, h2TransportError{code: -int32(resp.StatusCode)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CF /api HTTP %d (ray=%s)", resp.StatusCode, resp.Header.Get("cf-ray"))
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return nil, errors.New("CF /api returned HTML instead of MTProto")
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, h2MaxPacketBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > h2MaxPacketBytes {
		return nil, errors.New("CF /api response exceeded max packet size")
	}
	if resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength {
		return nil, fmt.Errorf("incomplete H2 response body (%d != %d)", len(raw), resp.ContentLength)
	}
	if len(raw)%4 != 0 {
		return nil, fmt.Errorf("CF /api response unaligned (%d bytes)", len(raw))
	}
	if len(raw) == 4 {
		code := int32(binary.LittleEndian.Uint32(raw))
		if code < 0 {
			return nil, h2TransportError{code: code}
		}
	}
	return raw, nil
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
	startedAt time.Time
	sentAt    time.Time
	receiving bool
	rotated   bool
	cancel    context.CancelFunc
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
		if !req.sentAt.IsZero() && !req.receiving && now.Sub(req.sentAt) >= ch.timing.replayOverdue {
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
		if req.receiving || req.sentAt.IsZero() || now.Sub(req.sentAt) < ch.timing.replayOverdue {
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
		return cands[i].sentAt.Before(cands[j].sentAt)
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

	reqCtx, reqCancel := context.WithCancel(ch.ctx)
	inf := &h2InFlight{
		bodyLen:   n,
		isReplay:  isReplay,
		packet:    pkt,
		startedAt: now,
		cancel:    reqCancel,
	}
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

	go ch.runRequest(reqCtx, inf, body)
	return true
}

func (ch *h2Channel) runRequest(reqCtx context.Context, inf *h2InFlight, body []byte) {
	defer ch.wg.Done()
	defer inf.cancel()
	defer ch.finishRequest(inf)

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

	respBody, err := ch.h2.postPacket(reqCtx, ch.host, body, onSent, onReceiving)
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
			ch.h2.errCount.Add(1)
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
				if replace.receiving || replace.sentAt.IsZero() || now.Sub(replace.sentAt) < ch.timing.replaySlotRotate {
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
