package tgbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/dns"
)

const (
	DefaultHost       = "127.0.0.1"
	LANHost           = "0.0.0.0"
	DefaultPort       = 1443
	maxBridgeConns    = 256
	maxBridgePerIP    = 32
	preAuthHSTimeout  = 5 * time.Second
)

// Config controls the local MTProto -> Cloudflare WebSocket Telegram bridge.
type Config struct {
	Enabled      bool   `json:"enabled"`
	Port         int    `json:"port"`
	Secret       string `json:"secret"`        // 32 hex chars (without "dd" prefix)
	CustomWorker string `json:"custom_worker"` // optional user Cloudflare Worker host (e.g. my-tg.workers.dev)
	LANEnabled   bool   `json:"lan_enabled"`   // bind 0.0.0.0 so phones on the same Wi-Fi can connect
}

// Status reports live bridge telemetry and ready-to-use tg://proxy deep links for the UI.
type Status struct {
	Running       bool   `json:"running"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Secret        string `json:"secret"`
	LinkSecret    string `json:"link_secret"`
	TGLink        string `json:"tg_link"`
	LANEnabled    bool   `json:"lan_enabled"`
	LANIP         string `json:"lan_ip,omitempty"`
	LANTGLink     string `json:"lan_tg_link,omitempty"`
	CustomWorker  string `json:"custom_worker,omitempty"`
	ActiveRoute   string `json:"active_route,omitempty"`
	ActiveConns   int64  `json:"active_conns"`
	TotalConns    uint64 `json:"total_conns"`
	BytesUp       uint64 `json:"bytes_up"`
	BytesDown     uint64 `json:"bytes_down"`
	H2Requests    uint64 `json:"h2_requests,omitempty"`
	H2Replays     uint64 `json:"h2_replays,omitempty"`
	H2Rotations   uint64 `json:"h2_rotations,omitempty"`
	H2Errors      uint64 `json:"h2_errors,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// Bridge runs a native zero-dependency MTProto (dd secret) -> Cloudflare WebSocket relay
// on loopback (or optional LAN) so Telegram Desktop and mobile work with ZERO sponsor channels
// and full end-to-end MTProto encryption even when Telegram's direct DC IPs are blackholed.
type Bridge struct {
	Resolver *dns.Resolver

	lifecycleMu sync.Mutex
	mu          sync.RWMutex
	running     bool
	cfg         Config
	secretBytes []byte
	listenPort  int
	ln          net.Listener
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	pool        *domainPool
	wsPool      *wsPool
	h2          *h2MediaClient
	activeRoute string
	lastError   string

	activeConns atomic.Int64
	totalConns  atomic.Uint64
	bytesUp     atomic.Uint64
	bytesDown   atomic.Uint64

	connSem  chan struct{}
	ipConnMu sync.Mutex
	ipConns  map[string]int
}

// New creates an idle Telegram WebSocket + HTTP/2 media bridge.
func New(resolver *dns.Resolver) *Bridge {
	return &Bridge{
		Resolver: resolver,
		pool:     newDomainPool(),
		wsPool:   newWSPool(),
		h2:       newH2MediaClient(resolver),
		connSem:  make(chan struct{}, maxBridgeConns),
		ipConns:  make(map[string]int),
	}
}

// NormalizeWorkerHost extracts a clean lowercase hostname from a user-provided Cloudflare Worker URL/host.
func NormalizeWorkerHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !isValidDomain(h) {
		return ""
	}
	return h
}

// Start launches (or cleanly restarts if config changed) the local MTProto -> WS bridge.
func (b *Bridge) Start(cfg Config) (Status, error) {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	cfg.CustomWorker = NormalizeWorkerHost(cfg.CustomWorker)
	secBytes, cleanHex, err := ParseSecret(cfg.Secret)
	if err != nil {
		cleanHex = GenerateSecret()
		secBytes, cleanHex, _ = ParseSecret(cleanHex)
	}
	cfg.Secret = cleanHex

	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	b.mu.Lock()
	if b.running && b.cfg == cfg {
		st := b.statusLocked()
		b.mu.Unlock()
		return st, nil
	}
	b.mu.Unlock()

	// Stop existing listener if reconfiguring
	b.stopLockedLifecycle()

	bindHost := DefaultHost
	if cfg.LANEnabled {
		bindHost = LANHost
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindHost, strconv.Itoa(cfg.Port)))
	if err != nil && cfg.Port == DefaultPort {
		// Fall back to nearby local ports if another tg-ws-proxy holds 1443
		for _, p := range []int{1444, 1445, 2443, 0} {
			if ln, err = net.Listen("tcp4", net.JoinHostPort(bindHost, strconv.Itoa(p))); err == nil {
				break
			}
		}
	}
	if err != nil {
		b.mu.Lock()
		b.lastError = err.Error()
		st := b.statusLocked()
		b.mu.Unlock()
		return st, fmt.Errorf("tgbridge listen: %w", err)
	}

	actualPort := cfg.Port
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		actualPort = ta.Port
	}

	ctx, cancel := context.WithCancel(context.Background())
	b.mu.Lock()
	b.running = true
	b.cfg = cfg
	b.secretBytes = secBytes
	b.listenPort = actualPort
	b.ln = ln
	b.cancel = cancel
	b.wsPool = newWSPool()
	b.lastError = ""
	if cfg.CustomWorker != "" {
		b.activeRoute = "CF Worker: " + cfg.CustomWorker
	} else {
		b.activeRoute = "Cloudflare H2+WS"
	}
	b.wg.Add(2)
	st := b.statusLocked()
	b.mu.Unlock()

	go b.acceptLoop(ctx, ln, secBytes, cfg.CustomWorker)
	go b.refreshLoop(ctx)

	log.Printf("[tgbridge] встроенный Telegram-мост запущен на %s:%d (MTProto -> CF HTTP/2 Media + WS Pool, без рекламы)", bindHost, actualPort)
	return st, nil
}

// Stop shuts down the local Telegram bridge cleanly.
func (b *Bridge) Stop() {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	b.stopLockedLifecycle()
}

func (b *Bridge) stopLockedLifecycle() {
	b.mu.Lock()
	if !b.running {
		b.mu.Unlock()
		return
	}
	b.running = false
	ln := b.ln
	cancel := b.cancel
	wp := b.wsPool
	b.ln = nil
	b.cancel = nil
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if wp != nil {
		wp.CloseAll()
	}
	if b.h2 != nil {
		b.h2.CloseIdle()
	}
	b.wg.Wait()
	log.Printf("[tgbridge] встроенный Telegram-мост остановлен")
}

// SetConfig updates persisted bridge configuration even when the bridge is stopped,
// ensuring Status() accurately reflects saved LANEnabled/CustomWorker/Secret values.
func (b *Bridge) SetConfig(cfg Config) {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	cfg.CustomWorker = NormalizeWorkerHost(cfg.CustomWorker)
	if secBytes, cleanHex, err := ParseSecret(cfg.Secret); err == nil {
		cfg.Secret = cleanHex
		b.mu.Lock()
		b.cfg = cfg
		b.secretBytes = secBytes
		b.mu.Unlock()
		return
	}
	b.mu.Lock()
	b.cfg = cfg
	b.mu.Unlock()
}

// Status returns a thread-safe snapshot of the bridge state and tg://proxy deep links.
func (b *Bridge) Status() Status {
	b.mu.RLock()
	st := b.statusLocked()
	b.mu.RUnlock()
	if st.LANEnabled && st.LinkSecret != "" {
		if ip := detectLANIPv4(); ip != "" {
			st.LANIP = ip
			st.LANTGLink = fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s", ip, st.Port, st.LinkSecret)
		}
	}
	return st
}

func (b *Bridge) statusLocked() Status {
	port := b.listenPort
	if port == 0 {
		port = b.cfg.Port
		if port == 0 {
			port = DefaultPort
		}
	}
	host := DefaultHost
	if b.cfg.LANEnabled {
		host = LANHost
	}
	linkSecret := ""
	tgLink := ""
	if b.cfg.Secret != "" {
		linkSecret = "dd" + b.cfg.Secret
		tgLink = fmt.Sprintf("tg://proxy?server=127.0.0.1&port=%d&secret=%s", port, linkSecret)
	}
	var h2Req, h2Rep, h2Rot, h2Err uint64
	if b.h2 != nil {
		h2Req = b.h2.requests.Load()
		h2Rep = b.h2.replays.Load()
		h2Rot = b.h2.rotations.Load()
		h2Err = b.h2.errCount.Load()
	}
	return Status{
		Running:      b.running,
		Host:         host,
		Port:         port,
		Secret:       b.cfg.Secret,
		LinkSecret:   linkSecret,
		TGLink:       tgLink,
		LANEnabled:   b.cfg.LANEnabled,
		CustomWorker: b.cfg.CustomWorker,
		ActiveRoute:  b.activeRoute,
		ActiveConns:  b.activeConns.Load(),
		TotalConns:   b.totalConns.Load(),
		BytesUp:      b.bytesUp.Load(),
		BytesDown:    b.bytesDown.Load(),
		H2Requests:   h2Req,
		H2Replays:    h2Rep,
		H2Rotations:  h2Rot,
		H2Errors:     h2Err,
		LastError:    b.lastError,
	}
}

func detectLANIPv4() string {
	conn, err := net.DialTimeout("udp4", "8.8.8.8:80", 500*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && ua.IP.To4() != nil {
		return ua.IP.To4().String()
	}
	return ""
}

func (b *Bridge) refreshLoop(ctx context.Context) {
	defer b.wg.Done()
	// Light background refresh of Flowseal's CF proxy domain list once at startup + hourly
	b.pool.RefreshFromGitHub(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.pool.RefreshFromGitHub(ctx)
		}
	}
}

func (b *Bridge) acceptLoop(ctx context.Context, ln net.Listener, secret []byte, customWorker string) {
	defer b.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
			continue
		}
		clientIP := ""
		if ra := conn.RemoteAddr(); ra != nil {
			if h, _, serr := net.SplitHostPort(ra.String()); serr == nil {
				clientIP = h
			}
		}
		if b.connSem == nil {
			b.connSem = make(chan struct{}, maxBridgeConns)
		}
		select {
		case b.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		if clientIP != "" {
			b.ipConnMu.Lock()
			if b.ipConns == nil {
				b.ipConns = make(map[string]int)
			}
			if b.ipConns[clientIP] >= maxBridgePerIP {
				b.ipConnMu.Unlock()
				<-b.connSem
				_ = conn.Close()
				continue
			}
			b.ipConns[clientIP]++
			b.ipConnMu.Unlock()
		}
		b.wg.Add(1)
		go func(c net.Conn, ip string) {
			defer func() {
				if ip != "" {
					b.ipConnMu.Lock()
					if b.ipConns[ip] <= 1 {
						delete(b.ipConns, ip)
					} else {
						b.ipConns[ip]--
					}
					b.ipConnMu.Unlock()
				}
				<-b.connSem
				b.wg.Done()
			}()
			b.activeConns.Add(1)
			b.totalConns.Add(1)
			defer b.activeConns.Add(-1)
			b.handleClient(ctx, c, secret, customWorker)
		}(conn, clientIP)
	}
}

func (b *Bridge) handleClient(ctx context.Context, client net.Conn, secret []byte, customWorker string) {
	defer client.Close()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Short pre-auth deadline; allocate 1 MiB socket buffers ONLY after secret handshake succeeds.
	var hs [handshakeLen]byte
	stopHS := context.AfterFunc(ctx, func() { _ = client.Close() })
	_ = client.SetReadDeadline(time.Now().Add(preAuthHSTimeout))
	_, hsErr := io.ReadFull(client, hs[:])
	stopHS()
	if hsErr != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	parsed, ok := parseClientHandshake(hs[:], secret)
	if !ok {
		return
	}

	dc := parsed.DC
	if dc == 203 {
		dc = 2
	}
	if dc < 1 || dc > 5 {
		return
	}
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(1024 * 1024)
		_ = tc.SetWriteBuffer(1024 * 1024)
	}
	dcIdx := int16(dc)
	if parsed.IsMedia {
		dcIdx = -dcIdx
	}

	relayInit, err := generateRelayInit(parsed.ProtoTag, dcIdx)
	if err != nil {
		return
	}
	cctx, err := buildCryptoCtx(parsed.ClientPreIV, secret, relayInit)
	if err != nil {
		return
	}

	// Fast-path #1: Dedicated HTTP/2 multiplexed media transport (POST /api) for photos, videos, and files!
	// Full Flowseal-parity replay/queue-drain engine; falls back seamlessly to pre-warmed WS if H2 preflight fails.
	if parsed.IsMedia && !parsed.IsTestDC && customWorker == "" && b.h2 != nil {
		if h2Host, base, h2OK := b.h2.selectHost(ctx, b.pool, dc); h2OK {
			b.mu.Lock()
			b.activeRoute = "Cloudflare H2 Media (" + base + ")"
			b.lastError = ""
			b.mu.Unlock()
			b.bridgeH2Media(ctx, client, h2Host, base, cctx, parsed.ProtoTagUint)
			return
		}
	}

	// Fast-path #2: Pre-warmed WebSocket pool (0 ms cold-handshake delay on active DCs!)
	var ws *wsConn
	var route string
	b.mu.RLock()
	wp := b.wsPool
	b.mu.RUnlock()

	if !parsed.IsTestDC && wp != nil {
		if pooled, pRoute, hit := wp.Pop(dc); hit {
			ws = pooled
			route = pRoute
		}
		// Lazily keep 2 idle WebSockets ready for this active DC
		wp.ScheduleRefill(ctx, dc, func(rctx context.Context) (*wsConn, string, error) {
			return b.dialUpstreamWS(rctx, dc, parsed.IsMedia, false, customWorker)
		})
	}

	if ws == nil {
		ws, route, err = b.dialUpstreamWS(ctx, dc, parsed.IsMedia, parsed.IsTestDC, customWorker)
		if err != nil {
			b.mu.Lock()
			b.lastError = fmt.Sprintf("DC%d: %v", dc, err)
			b.mu.Unlock()
			return
		}
	}
	defer ws.Close()

	b.mu.Lock()
	b.activeRoute = route
	b.lastError = ""
	b.mu.Unlock()

	if err := ws.SendBinary(relayInit[:]); err != nil {
		// If a pre-warmed pooled WS died while idle, transparently redial once!
		_ = ws.Close()
		ws, route, err = b.dialUpstreamWS(ctx, dc, parsed.IsMedia, parsed.IsTestDC, customWorker)
		if err != nil {
			return
		}
		defer ws.Close()
		b.mu.Lock()
		b.activeRoute = route
		b.lastError = ""
		b.mu.Unlock()
		if err := ws.SendBinary(relayInit[:]); err != nil {
			return
		}
	}

	splitter := newMsgSplitter(parsed.ProtoTagUint)
	b.relayLoop(ctx, client, ws, cctx, splitter)
}

func (b *Bridge) dialUpstreamWS(ctx context.Context, dc int, isMedia, isTest bool, customWorker string) (*wsConn, string, error) {
	wsPath := "/apiws"
	if isTest {
		wsPath = "/apiws_test"
	}

	// 1. User's dedicated Cloudflare Worker first (if configured)
	if customWorker != "" {
		dstIP := dcDefaultIPs[dc]
		if dstIP == "" {
			dstIP = dcDefaultIPs[2]
		}
		workerPath := fmt.Sprintf("/apiws?dst=%s&dc=%d", url.QueryEscape(dstIP), dc)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if ws, err := dialWebSocket(ctx, b.Resolver, customWorker, workerPath, true, 6*time.Second); err == nil {
			return ws, "CF Worker: " + customWorker, nil
		}
	}

	// 2. Cloudflare Proxy domain pool (kws{dc}.<domain>/apiws -> passes through Kordon's CF DPI bypass!)
	if !isTest {
		cands := b.pool.CandidatesForDC(dc)
		maxTries := 6
		if len(cands) < maxTries {
			maxTries = len(cands)
		}
		for i := 0; i < maxTries; i++ {
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			base := cands[i]
			host := fmt.Sprintf("kws%d.%s", dc, base)
			timeout := 4 * time.Second
			if i >= 2 {
				timeout = 5 * time.Second
			}
			ws, err := dialWebSocket(ctx, b.Resolver, host, wsPath, true, timeout)
			if err == nil {
				b.pool.MarkGood(dc, base)
				return ws, "Cloudflare WS (" + base + ")", nil
			}
			b.pool.MarkBad(base, 30*time.Second)
		}
	}

	// 3. Direct Telegram WebSocket fallback (tries official 149.154.167.220 WS edge for DC2/DC4 + SNI fronting!)
	directHosts := []string{fmt.Sprintf("kws%d.web.telegram.org", dc)}
	if isMedia {
		directHosts = []string{fmt.Sprintf("kws%d-1.web.telegram.org", dc), fmt.Sprintf("kws%d.web.telegram.org", dc)}
	}
	var lastErr error
	if !isTest && (dc == 2 || dc == 4) {
		const tgDirectWSIP = "149.154.167.220"
		for _, h := range directHosts {
			for _, sni := range []string{h, "sprinthost.ru"} {
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
				ws, err := dialWebSocketDirect(ctx, tgDirectWSIP, h, sni, wsPath, true, 4500*time.Millisecond)
				if err == nil {
					return ws, "Telegram Direct WS (" + h + ")", nil
				}
				lastErr = err
			}
		}
	}
	for _, h := range directHosts {
		ws, err := dialWebSocket(ctx, b.Resolver, h, wsPath, true, 5*time.Second)
		if err == nil {
			return ws, "Telegram WS (" + h + ")", nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("все маршруты WebSocket недоступны")
	}
	return nil, "", lastErr
}

func (b *Bridge) relayLoop(ctx context.Context, client net.Conn, ws *wsConn, cctx *cryptoCtx, splitter *msgSplitter) {
	done := make(chan struct{}, 2)
	stopPing := make(chan struct{})
	pingDone := make(chan struct{})

	// Periodic WebSocket Ping keepalive (30s) prevents Cloudflare from dropping idle chat sockets at ~100s.
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := ws.SendPing(); err != nil {
					return
				}
			}
		}
	}()

	// Client TCP -> Telegram WS (64KB buffers, decrypt client CTR -> encrypt Telegram CTR -> split per MTProto packet)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 64*1024)
		plain := make([]byte, 64*1024)
		out := make([]byte, 64*1024)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				b.bytesUp.Add(uint64(n))
				cctx.cltDec.XORKeyStream(plain[:n], buf[:n])
				cctx.tgEnc.XORKeyStream(out[:n], plain[:n])
				if splitter != nil {
					parts := splitter.split(out[:n], plain[:n])
					for _, p := range parts {
						if werr := ws.SendBinary(p); werr != nil {
							return
						}
					}
				} else {
					if werr := ws.SendBinary(out[:n]); werr != nil {
						return
					}
				}
			}
			if err != nil {
				if splitter != nil {
					if tail := splitter.flush(); len(tail) > 0 {
						_ = ws.SendBinary(tail)
					}
				}
				return
			}
		}
	}()

	// Telegram WS -> Client TCP (zero-allocation IN-PLACE CTR decrypt + re-encrypt!)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			data, err := ws.RecvBinary()
			if err != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			b.bytesDown.Add(uint64(len(data)))
			cctx.tgDec.XORKeyStream(data, data)
			cctx.cltEnc.XORKeyStream(data, data)
			_ = client.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, werr := client.Write(data); werr != nil {
				return
			}
			_ = client.SetWriteDeadline(time.Time{})
		}
	}()

	alreadyDone := false
	select {
	case <-ctx.Done():
	case <-done:
		alreadyDone = true
	}
	close(stopPing)
	_ = ws.Close()
	_ = client.Close()
	<-pingDone
	<-done
	if !alreadyDone {
		<-done
	}
}
