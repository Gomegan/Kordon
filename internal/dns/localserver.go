package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/netif"
)

type aiUpstreamCandidate struct {
	Name string
	URL  string
}

// Ordered pool of free public AI Smart-DoH (SNI-proxy) providers.
// Kordon probes each candidate end-to-end (DoH resolution + live TLS/HTTP to the returned SNI-proxy IP!)
// so a dead SNI proxy like dns.malw.link's 48.102.233.174 is automatically skipped.
var aiSmartDoHCandidates = []aiUpstreamCandidate{
	{Name: "magicdns.ru", URL: "https://dns.magicdns.ru/dns-query"},
	{Name: "geodema.love", URL: "https://dns.geodema.love/dns-query"},
	{Name: "dagami.ru", URL: "https://dns.dagami.ru/dns-query"},
	{Name: "malw.link", URL: "https://dns.malw.link/dns-query"},
	{Name: "malw.link-cf", URL: "https://5u35p8m9i7.cloudflare-gateway.com/dns-query"},
}

// Ordered pool of free public Twitch manifest Smart-DoH (SNI-proxy) providers.
// Routes ONLY usher.ttvnw.net & gql.twitch.tv through a foreign-exit TLS SNI proxy (ZERO MITM,
// ZERO OAuth token exposure!) so Twitch unlocks 1080p60/1440p60 while 100% of actual video segments
// (video-weaver/video-edge) stream directly from the user's ISP at full speed!
var twitchSmartDoHCandidates = []aiUpstreamCandidate{
	{Name: "xbox-dns.ru", URL: "https://xbox-dns.ru/dns-query"},
	{Name: "malw.link", URL: "https://dns.malw.link/dns-query"},
	{Name: "malw.link-cf", URL: "https://5u35p8m9i7.cloudflare-gateway.com/dns-query"},
}

var twitchUDPFallbacks = []string{
	"111.88.96.54:53",
	"111.88.96.55:53",
}

// Ordered pool of free public Spotify Smart-DoH (SNI-proxy) providers.
// Routes ONLY Spotify HTTPS/WSS login & API endpoints while keeping binary Access Points
// (ap-*.spotify.com:4070) and heavy audio/cover CDNs (scdn.co / spotifycdn.com) 100% direct.
var spotifySmartDoHCandidates = []aiUpstreamCandidate{
	{Name: "geodema.love", URL: "https://dns.geodema.love/dns-query"},
	{Name: "magicdns.ru", URL: "https://dns.magicdns.ru/dns-query"},
	{Name: "dagami.ru", URL: "https://dns.dagami.ru/dns-query"},
}

// Verified official Telegram edge IPs serving valid TLS certs and HTTP 200/101 for Telegram Web,
// API/OAuth, and DC2/DC4 WebSocket shards when default 149.154.167.99 is IP-blackholed.
var telegramWebFallbackIPs = []string{
	"149.154.167.220",
}

// AIProviderStatus describes the currently selected live AI or Twitch Smart-DoH provider for Web UI.
type AIProviderStatus struct {
	Enabled  bool   `json:"enabled"`
	Checked  bool   `json:"checked"`
	Provider string `json:"provider,omitempty"`
	ProxyIP  string `json:"proxy_ip,omitempty"`
	PingMs   int64  `json:"ping_ms,omitempty"`
}

// AIServiceCheck reports the live reachability of one AI platform through the active Smart-DoH SNI proxy.
type AIServiceCheck struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	OK         bool   `json:"ok"`
	ProxyIP    string `json:"proxy_ip,omitempty"`
	PingMs     int64  `json:"ping_ms"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// CheckAIServices tests Gemini, Claude, and ChatGPT individually through the currently active Smart-DoH upstream.
func (s *LocalServer) CheckAIServices(ctx context.Context) []AIServiceCheck {
	if s == nil {
		return nil
	}
	targets := []struct {
		name string
		host string
		path string
	}{
		{"Google Gemini", "gemini.google.com", "/app"},
		{"Anthropic Claude", "claude.ai", "/"},
		{"OpenAI ChatGPT", "chatgpt.com", "/"},
	}

	s.aiMu.RLock()
	activeURL := s.aiActiveURL
	mainPinned := strings.TrimSpace(s.aiStatus.ProxyIP)
	geminiPinned := strings.TrimSpace(s.geminiProxyIP)
	s.aiMu.RUnlock()

	checkOne := func(name, host, path, overrideIP string) AIServiceCheck {
		chk := AIServiceCheck{Name: name, Host: host}
		if !s.aiUnlock.Load() || (activeURL == "" && mainPinned == "" && geminiPinned == "" && overrideIP == "") {
			chk.Error = "AI Unlock выключен или нет живого SNI-прокси"
			return chk
		}
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()

		var ip net.IP
		if overrideIP != "" {
			ip = net.ParseIP(overrideIP).To4()
		} else if host == "gemini.google.com" && geminiPinned != "" {
			ip = net.ParseIP(geminiPinned).To4()
		} else if mainPinned != "" {
			ip = net.ParseIP(mainPinned).To4()
		}
		if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
			if activeURL == "" || s.Resolver == nil {
				chk.Error = "нет живого SNI-прокси"
				return chk
			}
			qA, err := encodeDNSQuery(host, TypeA)
			if err != nil {
				chk.Error = err.Error()
				return chk
			}
			respWire, err := s.Resolver.doDoHPost(pCtx, activeURL, qA)
			if err != nil {
				chk.Error = "DoH: " + err.Error()
				return chk
			}
			ips, _, err := decodeDNSResponse(respWire)
			if err != nil || len(ips) == 0 {
				chk.Error = "пустой DNS-ответ"
				return chk
			}
			ip = ips[0].To4()
		}
		if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
			chk.Error = "некорректный или заблокированный IP"
			return chk
		}
		chk.ProxyIP = ip.String()
		if s.probeDirectAIHook != nil {
			latMs, ok := s.probeDirectAIHook(pCtx, ip.String(), host, path)
			chk.PingMs = latMs
			if ok {
				chk.OK = true
				chk.HTTPStatus = http.StatusOK
			} else {
				chk.Error = "таймаут или /sorry/"
			}
			return chk
		}
		start := time.Now()
		tr := &http.Transport{
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
			IdleConnTimeout:   10 * time.Second,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3500 * time.Millisecond, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), "443"))
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Timeout: 4500 * time.Millisecond,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: tr,
		}
		req, _ := http.NewRequestWithContext(pCtx, http.MethodGet, "https://"+host+path, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
		resp, err := client.Do(req)
		if err != nil {
			chk.Error = err.Error()
			return chk
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		chk.PingMs = time.Since(start).Milliseconds()
		chk.HTTPStatus = resp.StatusCode
		if isGoogleSorryOrRateLimited(resp, body) {
			chk.OK = false
			chk.Error = "Google /sorry/ (прокси перегружен — нажмите «Сменить ИИ-прокси»)"
		} else if isHealthyProbeHTTPStatus(resp.StatusCode) {
			chk.OK = true
		} else {
			chk.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return chk
	}

	results := make([]AIServiceCheck, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, name, host, path string) {
			defer wg.Done()
			results[idx] = checkOne(name, host, path, "")
		}(i, t.name, t.host, t.path)
	}
	wg.Wait()

	// Auto-heal Gemini immediately on timeout or /sorry/ without disrupting working Claude/ChatGPT.
	if s.aiUnlock.Load() && len(results) > 0 && !results[0].OK && ctx.Err() == nil {
		if s.healGeminiUpstream(ctx, results[0].ProxyIP) {
			s.aiMu.RLock()
			newGemIP := strings.TrimSpace(s.geminiProxyIP)
			if newGemIP == "" {
				newGemIP = strings.TrimSpace(s.aiStatus.ProxyIP)
			}
			s.aiMu.RUnlock()
			if newGemIP != "" {
				results[0] = checkOne(targets[0].name, targets[0].host, targets[0].path, newGemIP)
			}
		}
	}
	return results
}

const (
	maxDNSCacheEntries      = 4096
	maxDNSCacheBytes        = 8 << 20
	maxConcurrentUDPQueries = 64
	maxConcurrentTCPQueries = 16
	dnsStaleGrace           = 5 * time.Minute
	dnsStaleReplyTTL        = uint32(5)
	maxConcurrentSWR        = 8
	defaultDoHHedgeDelay    = 80 * time.Millisecond
	defaultSNIGraceWindow   = 450 * time.Millisecond
)

type dnsCacheKey struct {
	qname string
	qtype uint16
}

type dnsCacheEntry struct {
	wire       []byte
	expiresAt  time.Time
	staleUntil time.Time // non-zero enables Stale-While-Revalidate for non-AI NOERROR entries
	nextSWRAt  time.Time // backoff gate after a failed background SWR attempt
	isAI       bool
}

type cacheLookupState uint8

const (
	cacheMiss cacheLookupState = iota
	cacheHitFresh
	cacheHitStale
)

type sniProbeOutcome struct {
	cand   aiUpstreamCandidate
	ip     string
	latMs  int64
	reason string
	ok     bool
}

type dohEvalKind uint8

const (
	dohEvalSkip dohEvalKind = iota
	dohEvalAccept
	dohEvalErrStatus
	dohEvalEmptyA
	dohEvalSinkhole
	dohEvalMetaFallback
	dohEvalTwitchFallback
)

type dohEvalResult struct {
	kind       dohEvalKind
	resp       []byte
	decodedIPs []net.IP
}

// LocalServer is a high-speed caching local UDP DNS server (127.0.0.1:53 + [::1]:53) that forwards:
// - Russian/local domains -> Yandex DNS (77.88.8.8) for fastest RU CDN routing
// - AI services (Gemini, Claude, ChatGPT, Grok, Copilot) -> Auto-verified live Smart-DoH SNI-proxy when AIUnlock is enabled
// - All other foreign domains -> DoH (Google ECS / Quad9 / Cloudflare) to defeat ISP DNS poisoning
type LocalServer struct {
	ListenAddr     string
	ListenAddrV6   string
	Resolver       *Resolver
	IsBusy         func() bool   // optional callback (e.g. Synthesizer.IsSynthesizing) to avoid AI probing mid-synthesis
	IsGameRunning  func() string // optional callback returning active game name so periodic DNS probes stay silent mid-match
	OnCacheFlushed func()        // optional hook (e.g. FlushWindowsDNS) fired when AI/Twitch DNS routes change
	ruUpstream     string
	aiUnlock       atomic.Bool

	aiMu              sync.RWMutex
	aiActiveURL       string
	aiStatus          AIProviderStatus
	aiEpoch           atomic.Uint64
	geminiProxyIP     string
	geminiProvider    string
	aiConsecFails     int
	aiRefreshing      atomic.Bool
	geminiHealing     atomic.Bool
	probeDirectAIHook func(ctx context.Context, ipStr, host, path string) (int64, bool)
	findGeminiHook    func(ctx context.Context, avoidIP string) (name, ip string, latMs int64, ok bool)

	twitchUnlock      atomic.Bool
	twitchMu          sync.RWMutex
	twitchActiveURL   string
	twitchStatus      AIProviderStatus
	twitchEpoch       atomic.Uint64
	twitchConsecFails int
	twitchRefreshing    atomic.Bool
	probeTwitchDoHHook  func(ctx context.Context, dohURL string) (string, int64, string, bool)

	spotifyUnlock       atomic.Bool
	spotifyMu           sync.RWMutex
	spotifyActiveURL    string
	spotifyStatus       AIProviderStatus
	spotifyEpoch        atomic.Uint64
	spotifyConsecFails  int
	spotifyRefreshing   atomic.Bool
	probeSpotifyIPHook  func(ctx context.Context, ip net.IP) (string, int64, string, bool)
	probeSpotifyDoHHook func(ctx context.Context, dohURL string) (string, int64, string, bool)
	probeAIUpstreamHook func(ctx context.Context, dohURL, host, path, avoidIP string, requireClaude bool) (string, int64, bool)

	twitchCleanMu    sync.RWMutex
	twitchCleanCache map[string]twitchCleanEntry
	twitchCleanLogAt atomic.Int64
	aiPinLogAt       atomic.Int64

	tgWebMu         sync.RWMutex
	tgWebFallbackIP string
	tgWebChecked    bool
	tgWebFailed     bool
	tgWebRefreshing atomic.Bool
	probeTGWebHook  func(ctx context.Context, ipStr string) (int64, bool)

	cacheMu            sync.RWMutex
	cache              map[dnsCacheKey]dnsCacheEntry
	cacheBytes         int
	cacheGen           atomic.Uint64
	swrMu              sync.Mutex
	swrInFlight        map[dnsCacheKey]struct{}
	swrSem             chan struct{}
	serverCtxMu        sync.RWMutex
	serverCtx          context.Context
	dohHedgeDelay      time.Duration // 0 => defaultDoHHedgeDelay (80ms); < 0 => disabled
	sniGraceWindow     time.Duration // 0 => defaultSNIGraceWindow (450ms); < 0 => 0
	flushNotifyPending atomic.Bool
	udpSem             chan struct{}
	tcpSem             chan struct{}

	antiDropECH         atomic.Bool
	ipv6SuppressForeign atomic.Bool
	quicDropMu          sync.RWMutex
	quicDropSet         map[string]struct{}

	ytBlockMu  sync.RWMutex
	ytBlockSet map[string]struct{} // normalized sn-<cluster> prefixes blocked with NXDOMAIN (ZERO hosts file edits!)

	tcpBoostReady atomic.Pointer[func() bool] // optional runtime predicate (e.g. engine running and DNS not paused for VPN)
	tcpBoostMu    sync.RWMutex
	tcpBoostIP    net.IP
	tcpBoostHosts map[string]struct{}
}

// NewLocalServer creates a caching local DNS server bound to listenAddr (typically "127.0.0.1:53")
// and best-effort IPv6 loopback "[::1]:53".
func NewLocalServer(listenAddr string, resolver *Resolver) *LocalServer {
	s := &LocalServer{
		ListenAddr:   listenAddr,
		ListenAddrV6: "[::1]:53",
		Resolver:     resolver,
		ruUpstream:   "77.88.8.8:53",
		aiActiveURL:  aiSmartDoHCandidates[0].URL, // magicdns.ru live default until end-to-end probe completes
		aiStatus: AIProviderStatus{
			Enabled:  true,
			Provider: aiSmartDoHCandidates[0].Name,
		},
		twitchActiveURL: twitchSmartDoHCandidates[0].URL, // xbox-dns.ru live default until end-to-end probe completes
		twitchStatus: AIProviderStatus{
			Enabled:  true,
			Provider: twitchSmartDoHCandidates[0].Name,
		},
		spotifyActiveURL: spotifySmartDoHCandidates[0].URL, // geodema.love live default until end-to-end probe completes
		spotifyStatus: AIProviderStatus{
			Enabled:  true,
			Provider: spotifySmartDoHCandidates[0].Name,
		},
		cache:            make(map[dnsCacheKey]dnsCacheEntry, 256),
		swrInFlight:      make(map[dnsCacheKey]struct{}),
		swrSem:           make(chan struct{}, maxConcurrentSWR),
		twitchCleanCache: make(map[string]twitchCleanEntry),
		udpSem:           make(chan struct{}, maxConcurrentUDPQueries),
		tcpSem:           make(chan struct{}, maxConcurrentTCPQueries),
	}
	s.cacheGen.Store(1)
	s.aiUnlock.Store(true)
	s.twitchUnlock.Store(true)
	s.spotifyUnlock.Store(true)
	s.antiDropECH.Store(true)
	return s
}

// SetAntiDropECH toggles RFC 9460 HTTPS ECH/H3 sanitization and foreign IPv6-Guard suppression.
func (s *LocalServer) SetAntiDropECH(enabled bool) {
	if s == nil {
		return
	}
	prev := s.antiDropECH.Swap(enabled)
	if prev != enabled {
		s.flushAllCache()
	}
}

// SetTCPBoost configures loopback A-record steering for allowlisted hosts handled by Kordon's
// TLS-passthrough TCP Smart-Port relay. Passing an empty bindIP or hosts disables steering.
func (s *LocalServer) SetTCPBoost(bindIP string, hosts []string) {
	if s == nil {
		return
	}
	ip := net.ParseIP(strings.TrimSpace(bindIP)).To4()
	newHosts := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if norm != "" {
			newHosts[norm] = struct{}{}
		}
	}
	if ip == nil || len(newHosts) == 0 {
		ip = nil
		newHosts = nil
	}

	s.tcpBoostMu.Lock()
	toFlush := make(map[string]struct{}, len(s.tcpBoostHosts)+len(newHosts))
	for h := range s.tcpBoostHosts {
		toFlush[h] = struct{}{}
	}
	for h := range newHosts {
		toFlush[h] = struct{}{}
	}
	changed := !s.tcpBoostIP.Equal(ip) || len(s.tcpBoostHosts) != len(newHosts)
	if !changed {
		for h := range newHosts {
			if _, ok := s.tcpBoostHosts[h]; !ok {
				changed = true
				break
			}
		}
	}
	if ip != nil {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		s.tcpBoostIP = cp
	} else {
		s.tcpBoostIP = nil
	}
	s.tcpBoostHosts = newHosts
	s.tcpBoostMu.Unlock()

	if len(toFlush) > 0 {
		s.cacheMu.Lock()
		s.cacheGen.Add(1)
		for k, ent := range s.cache {
			if _, hit := toFlush[k.qname]; hit {
				s.cacheBytes -= len(ent.wire)
				if s.cacheBytes < 0 {
					s.cacheBytes = 0
				}
				delete(s.cache, k)
			}
		}
		s.cacheMu.Unlock()
	}
	if changed {
		s.notifyCacheFlushed()
	}
}

// SetTCPBoostReady atomically installs the optional runtime predicate controlling whether TCPBoost
// loopback steering is active. Safe to call concurrently with active DNS serving.
func (s *LocalServer) SetTCPBoostReady(fn func() bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.tcpBoostReady.Store(nil)
		return
	}
	cp := fn
	s.tcpBoostReady.Store(&cp)
}

func (s *LocalServer) matchTCPBoost(qname string) (net.IP, bool) {
	if s == nil {
		return nil, false
	}
	if fnPtr := s.tcpBoostReady.Load(); fnPtr != nil && *fnPtr != nil && !(*fnPtr)() {
		return nil, false
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if norm == "" {
		return nil, false
	}
	s.tcpBoostMu.RLock()
	ip := s.tcpBoostIP
	_, ok := s.tcpBoostHosts[norm]
	s.tcpBoostMu.RUnlock()
	if !ok || ip == nil {
		return nil, false
	}
	return ip, true
}

// SetQUICDropDomains sets the normalized set of domains whose HTTPS RR "h3" ALPN tokens
// are stripped in DNS so browsers switch to TCP 443 in 0 ms without waiting for QUIC drops.
func (s *LocalServer) SetQUICDropDomains(domains []string) {
	if s == nil {
		return
	}
	next := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if norm != "" {
			next[norm] = struct{}{}
		}
	}
	s.quicDropMu.Lock()
	changed := len(next) != len(s.quicDropSet)
	if !changed {
		for k := range next {
			if _, ok := s.quicDropSet[k]; !ok {
				changed = true
				break
			}
		}
	}
	s.quicDropSet = next
	s.quicDropMu.Unlock()
	if changed {
		s.flushAllCache()
	}
}

func (s *LocalServer) isQUICDropDomain(host string) bool {
	if s == nil || host == "" {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	s.quicDropMu.RLock()
	defer s.quicDropMu.RUnlock()
	if len(s.quicDropSet) == 0 {
		return false
	}
	for dom := range s.quicDropSet {
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

// IsGoogleVideoNodeHost strictly validates that host matches the exact YouTube GGC cache node format:
// rr<digits>---sn-<cluster>.googlevideo.com (lowercase alphanumerics and hyphens in <cluster>).
// Apex domains (googlevideo.com, redirector.googlevideo.com, youtube.com) and lookalikes ALWAYS return false.
func IsGoogleVideoNodeHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	const suffix = ".googlevideo.com"
	if !strings.HasSuffix(h, suffix) {
		return false
	}
	rest := strings.TrimSuffix(h, suffix)
	if !strings.HasPrefix(rest, "rr") {
		return false
	}
	rest = strings.TrimPrefix(rest, "rr")
	idx := strings.Index(rest, "---sn-")
	if idx <= 0 {
		return false
	}
	digits := rest[:idx]
	cluster := rest[idx+len("---sn-"):]
	if len(cluster) == 0 {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	for i := 0; i < len(cluster); i++ {
		c := cluster[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// GoogleVideoClusterPrefix returns the canonical "sn-<cluster>" identity for a valid GGC node host,
// or "" if host fails IsGoogleVideoNodeHost.
func GoogleVideoClusterPrefix(host string) string {
	if !IsGoogleVideoNodeHost(host) {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	rest := strings.TrimSuffix(h, ".googlevideo.com")
	idx := strings.Index(rest, "---sn-")
	if idx < 0 {
		return ""
	}
	return rest[idx+3:] // "sn-<cluster>"
}

// NormalizeYTClusterID validates and normalizes a GGC cluster identifier (accepting either
// "sn-<cluster>" or a full "rrN---sn-<cluster>.googlevideo.com" node hostname).
func NormalizeYTClusterID(raw string) string {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if s == "" {
		return ""
	}
	if strings.HasSuffix(s, ".googlevideo.com") {
		return GoogleVideoClusterPrefix(s)
	}
	if !strings.HasPrefix(s, "sn-") || len(s) <= 3 {
		return ""
	}
	body := s[3:]
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return ""
		}
	}
	return s
}

// SetBlockedYTClusters replaces the in-memory set of throttled/dead YouTube GGC cluster IDs
// ("sn-<cluster>") that Kordon's local DNS returns NXDOMAIN for, forcing the YouTube player to fail fast
// onto healthy clusters WITHOUT touching the Windows hosts file.
func (s *LocalServer) SetBlockedYTClusters(clusters []string) {
	if s == nil {
		return
	}
	next := make(map[string]struct{}, len(clusters))
	for _, raw := range clusters {
		if cid := NormalizeYTClusterID(raw); cid != "" {
			next[cid] = struct{}{}
		}
	}
	s.ytBlockMu.Lock()
	changed := len(next) != len(s.ytBlockSet)
	if !changed {
		for k := range next {
			if _, ok := s.ytBlockSet[k]; !ok {
				changed = true
				break
			}
		}
	}
	s.ytBlockSet = next
	s.ytBlockMu.Unlock()
	if changed {
		s.flushAllCache()
	}
}

// BlockedYTClusters returns a sorted copy of currently blocked GGC cluster IDs.
func (s *LocalServer) BlockedYTClusters() []string {
	if s == nil {
		return nil
	}
	s.ytBlockMu.RLock()
	defer s.ytBlockMu.RUnlock()
	if len(s.ytBlockSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(s.ytBlockSet))
	for k := range s.ytBlockSet {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *LocalServer) isBlockedYTClusterHost(host string) bool {
	if s == nil || host == "" {
		return false
	}
	cid := GoogleVideoClusterPrefix(host)
	if cid == "" {
		return false
	}
	s.ytBlockMu.RLock()
	_, blocked := s.ytBlockSet[cid]
	s.ytBlockMu.RUnlock()
	return blocked
}

// IPv6GuardActive reports whether foreign AAAA suppression is currently active due to blocked/broken IPv6.
func (s *LocalServer) IPv6GuardActive() bool {
	if s == nil {
		return false
	}
	return s.ipv6SuppressForeign.Load()
}

// ProbeIPv6Health checks whether the host has global IPv6 connectivity that works for foreign TLS endpoints.
// If global IPv6 exists on the adapter but foreign IPv6 TLS fails/times out while IPv4 succeeds,
// foreign AAAA records are cleanly suppressed (keeping .ru IPv6 untouched) to avoid Happy Eyeballs stalls.
func (s *LocalServer) ProbeIPv6Health(ctx context.Context) {
	if s == nil || !hasGlobalIPv6Addr() {
		if s != nil {
			s.ipv6SuppressForeign.Store(false)
		}
		return
	}

	probeV6 := func(addr, sni string) bool {
		dctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer cancel()
		conn, err := (&net.Dialer{Timeout: 1400 * time.Millisecond, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp6", addr)
		if err != nil {
			return false
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
		_ = conn.SetDeadline(time.Now().Add(1400 * time.Millisecond))
		return tc.HandshakeContext(dctx) == nil
	}
	probeV4 := func(addr, sni string) bool {
		dctx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		defer cancel()
		conn, err := (&net.Dialer{Timeout: 1400 * time.Millisecond, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp4", addr)
		if err != nil {
			return false
		}
		defer conn.Close()
		tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12})
		_ = conn.SetDeadline(time.Now().Add(1400 * time.Millisecond))
		return tc.HandshakeContext(dctx) == nil
	}

	v6OK := probeV6("[2606:4700:4700::1111]:443", "cloudflare-dns.com") || probeV6("[2001:4860:4860::8888]:443", "dns.google")
	if v6OK {
		prev := s.ipv6SuppressForeign.Swap(false)
		if prev {
			s.flushAllCache()
		}
		return
	}
	v4OK := probeV4("1.1.1.1:443", "cloudflare-dns.com") || probeV4("8.8.8.8:443", "dns.google")
	if v4OK {
		prev := s.ipv6SuppressForeign.Swap(true)
		if !prev {
			log.Printf("[dns] IPv6-Guard: обнаружен нестабильный/блокируемый IPv6 на зарубежных сайтах — зарубежные AAAA переведены на IPv4 (.ru IPv6 сохранён)")
			s.flushAllCache()
		}
	}
}

func hasGlobalIPv6Addr() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP == nil || ipn.IP.To4() != nil {
				continue
			}
			if ipn.IP.IsGlobalUnicast() && !ipn.IP.IsPrivate() {
				ip16 := ipn.IP.To16()
				if ip16 == nil {
					continue
				}
				// Skip Teredo (2001:0000::/32) and 6to4 (2002::/16) transition addresses.
				if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
					continue
				}
				if ip16[0] == 0x20 && ip16[1] == 0x02 {
					continue
				}
				return true
			}
		}
	}
	return false
}

// SetAIUnlock toggles Smart-DoH routing for geo-blocked AI services (Gemini, Claude, ChatGPT)
// and flushes cached AI DNS records so the browser immediately picks up the new routing.
func (s *LocalServer) SetAIUnlock(enabled bool) {
	if s == nil {
		return
	}
	prev := s.aiUnlock.Swap(enabled)
	s.aiMu.Lock()
	s.aiStatus.Enabled = enabled
	s.aiMu.Unlock()
	if prev != enabled {
		s.flushAICache()
	}
}

// SetTwitchUnlock toggles Smart-DoH 1080p/1440p (2K) manifest routing for Twitch (usher.ttvnw.net + gql.twitch.tv).
func (s *LocalServer) SetTwitchUnlock(enabled bool) {
	if s == nil {
		return
	}
	prev := s.twitchUnlock.Swap(enabled)
	s.twitchMu.Lock()
	s.twitchStatus.Enabled = enabled
	s.twitchMu.Unlock()
	if prev != enabled {
		s.flushAICache()
	}
}

// ActiveTwitchStatus returns the currently selected live Twitch 1080p/1440p Smart-DoH SNI-proxy status.
func (s *LocalServer) ActiveTwitchStatus() AIProviderStatus {
	if s == nil {
		return AIProviderStatus{}
	}
	s.twitchMu.RLock()
	defer s.twitchMu.RUnlock()
	st := s.twitchStatus
	st.Enabled = s.twitchUnlock.Load()
	return st
}

// RefreshTwitchUpstream probes Twitch manifest Smart-DoH candidates end-to-end in parallel
// (verifying the returned SNI proxy is NOT a direct Fastly/AWS IP and responds cleanly to TLS on
// gql.twitch.tv), selecting the fastest healthy proxy within the grace window.
func (s *LocalServer) RefreshTwitchUpstream(ctx context.Context) {
	if s == nil || !s.twitchUnlock.Load() {
		return
	}
	if !s.twitchRefreshing.CompareAndSwap(false, true) {
		return
	}
	defer s.twitchRefreshing.Store(false)

	winner, found, failures := s.pickFastestHealthySNI(ctx, twitchSmartDoHCandidates, func(pCtx context.Context, c aiUpstreamCandidate) sniProbeOutcome {
		var (
			ip     string
			latMs  int64
			reason string
			ok     bool
		)
		if s.probeTwitchDoHHook != nil {
			ip, latMs, reason, ok = s.probeTwitchDoHHook(pCtx, c.URL)
		} else {
			ip, latMs, reason, ok = s.probeTwitchUpstream(pCtx, c.URL)
		}
		return sniProbeOutcome{cand: c, ip: ip, latMs: latMs, reason: reason, ok: ok}
	})
	if ctx.Err() != nil {
		return
	}
	for _, f := range failures {
		log.Printf("[dns] Twitch 1080p/2K: кандидат %s пропущен (%s)", f.cand.Name, f.reason)
	}
	if found {
		s.setActiveTwitch(winner.cand.URL, AIProviderStatus{
			Enabled:  s.twitchUnlock.Load(),
			Checked:  true,
			Provider: winner.cand.Name,
			ProxyIP:  winner.ip,
			PingMs:   winner.latMs,
		})
		log.Printf("[dns] Twitch 1080p/2K: выбран живой SNI-прокси %s (%s, %d ms) для usher/gql (видео идёт напрямую)", winner.cand.Name, winner.ip, winner.latMs)
		return
	}

	// Fallback: probe xbox-dns.ru direct UDP resolvers in parallel in case DoH is blocked on ISP
	udpCands := make([]aiUpstreamCandidate, len(twitchUDPFallbacks))
	for i, addr := range twitchUDPFallbacks {
		udpCands[i] = aiUpstreamCandidate{Name: "xbox-dns-udp", URL: addr}
	}
	udpWinner, udpFound, udpFailures := s.pickFastestHealthySNI(ctx, udpCands, func(pCtx context.Context, c aiUpstreamCandidate) sniProbeOutcome {
		ip, latMs, reason, ok := s.probeTwitchUDP(pCtx, c.URL)
		return sniProbeOutcome{cand: c, ip: ip, latMs: latMs, reason: reason, ok: ok}
	})
	if ctx.Err() != nil {
		return
	}
	for _, f := range udpFailures {
		log.Printf("[dns] Twitch 1080p/2K: UDP %s пропущен (%s)", f.cand.URL, f.reason)
	}
	if udpFound {
		s.setActiveTwitch("udp://"+udpWinner.cand.URL, AIProviderStatus{
			Enabled:  s.twitchUnlock.Load(),
			Checked:  true,
			Provider: "xbox-dns-udp",
			ProxyIP:  udpWinner.ip,
			PingMs:   udpWinner.latMs,
		})
		log.Printf("[dns] Twitch 1080p/2K: выбран живой UDP-резолвер %s -> SNI-прокси %s (%d ms)", udpWinner.cand.URL, udpWinner.ip, udpWinner.latMs)
		return
	}

	s.setActiveTwitch("", AIProviderStatus{
		Enabled: s.twitchUnlock.Load(),
		Checked: true,
	})
	log.Printf("[dns] Twitch 1080p/2K: SNI-прокси временно недоступны — используется обычный DoH")
}

func (s *LocalServer) setActiveTwitch(url string, st AIProviderStatus) {
	s.twitchMu.Lock()
	changed := s.twitchActiveURL != url || s.twitchStatus.ProxyIP != st.ProxyIP
	s.twitchActiveURL = url
	s.twitchStatus = st
	s.twitchConsecFails = 0
	s.twitchEpoch.Add(1)
	s.twitchMu.Unlock()
	if changed {
		s.flushAICache()
	}
}

// RefreshTwitchUpstreamPeriodic checks the currently pinned Twitch SNI-proxy IP directly and
// only triggers a full provider failover after 2 consecutive failures (pausing during active games).
func (s *LocalServer) RefreshTwitchUpstreamPeriodic(ctx context.Context) {
	if s == nil || !s.twitchUnlock.Load() {
		return
	}
	if s.IsBusy != nil && s.IsBusy() {
		return
	}
	if s.IsGameRunning != nil && s.IsGameRunning() != "" {
		return
	}

	s.twitchMu.RLock()
	activeURL := s.twitchActiveURL
	proxyIP := s.twitchStatus.ProxyIP
	epoch := s.twitchEpoch.Load()
	s.twitchMu.RUnlock()

	if activeURL != "" && proxyIP != "" {
		if ip := net.ParseIP(proxyIP).To4(); ip != nil {
			pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			_, latMs, _, ok := s.verifyTwitchProxyIP(pCtx, ip)
			cancel()
			if ctx.Err() != nil || s.twitchEpoch.Load() != epoch {
				return
			}
			if ok {
				s.twitchMu.Lock()
				if s.twitchEpoch.Load() == epoch {
					s.twitchConsecFails = 0
					s.twitchStatus.PingMs = latMs
					s.twitchStatus.Checked = true
				}
				s.twitchMu.Unlock()
				return
			}
			s.twitchMu.Lock()
			if s.twitchEpoch.Load() != epoch {
				s.twitchMu.Unlock()
				return
			}
			s.twitchConsecFails++
			fails := s.twitchConsecFails
			s.twitchMu.Unlock()
			if fails < 2 {
				return
			}
		}
	}
	if ctx.Err() != nil || s.twitchEpoch.Load() != epoch {
		return
	}
	s.RefreshTwitchUpstream(ctx)
}

func (s *LocalServer) probeTwitchUpstream(ctx context.Context, dohURL string) (string, int64, string, bool) {
	if s.Resolver == nil {
		return "", 0, "resolver не инициализирован", false
	}
	pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	qA, err := encodeDNSQuery("gql.twitch.tv", TypeA)
	if err != nil {
		cancel()
		return "", 0, err.Error(), false
	}
	respWire, err := s.Resolver.doDoHPost(pCtx, dohURL, qA)
	cancel()
	if err != nil {
		return "", 0, "DoH: " + err.Error(), false
	}
	ips, _, err := decodeDNSResponse(respWire)
	if err != nil || len(ips) == 0 {
		return "", 0, "пустой A-ответ", false
	}
	targetIP := ips[0].To4()
	var lastReason string
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return "", 0, ctx.Err().Error(), false
		}
		if attempt > 0 {
			timer := time.NewTimer(150 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return "", 0, ctx.Err().Error(), false
			}
		}
		aCtx, aCancel := context.WithTimeout(ctx, 6500*time.Millisecond)
		ip, latMs, reason, ok := s.verifyTwitchProxyIP(aCtx, targetIP)
		aCancel()
		if ok {
			return ip, latMs, "", true
		}
		lastReason = reason
		if strings.Contains(reason, "Fastly") || strings.Contains(reason, "некорректный IP") {
			break
		}
	}
	return "", 0, lastReason, false
}

func (s *LocalServer) probeTwitchUDP(ctx context.Context, udpAddr string) (string, int64, string, bool) {
	pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	qA, err := encodeDNSQuery("gql.twitch.tv", TypeA)
	if err != nil {
		return "", 0, err.Error(), false
	}
	respWire, err := forwardRawUDP(pCtx, qA, udpAddr, s.boundIfIdx())
	if err != nil {
		return "", 0, "UDP: " + err.Error(), false
	}
	ips, _, err := decodeDNSResponse(respWire)
	if err != nil || len(ips) == 0 {
		return "", 0, "пустой A-ответ", false
	}
	return s.verifyTwitchProxyIP(pCtx, ips[0].To4())
}

func buildTwitchGQLProbeRequest(ctx context.Context) (*http.Request, error) {
	// Twitch's gql.twitch.tv tarpits/drops HTTP GET requests (5s+ timeout even directly on Fastly)
	// and only responds promptly to HTTP POST GraphQL requests.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://gql.twitch.tv/gql", strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Client-Id", "kimne78kx3ncx6brgo4mv6wki5h1ko")
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func (s *LocalServer) verifyTwitchProxyIP(ctx context.Context, ip net.IP) (string, int64, string, bool) {
	if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
		return "", 0, fmt.Sprintf("некорректный IP %v", ip), false
	}
	// Ignore direct Fastly/Twitch IPs (151.101.*, 146.75.*, 199.232.*) which are not SNI proxies
	if (ip[0] == 151 && ip[1] == 101) || (ip[0] == 146 && ip[1] == 75) || (ip[0] == 199 && ip[1] == 232) {
		return "", 0, fmt.Sprintf("прямой Fastly IP %s (не прокси)", ip), false
	}

	start := time.Now()
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		IdleConnTimeout:   10 * time.Second,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "gql.twitch.tv"},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), "443"))
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   6500 * time.Millisecond,
		Transport: tr,
	}
	req, err := buildTwitchGQLProbeRequest(ctx)
	if err != nil {
		return "", 0, err.Error(), false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Sprintf("TLS %s: %v", ip, err), false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if len(body) > 0 {
		bl := strings.ToLower(string(body))
		if strings.Contains(bl, "authz_geo") || strings.Contains(bl, "geo_blocked") {
			return "", 0, fmt.Sprintf("геоблок Twitch (%s)", ip), false
		}
	}
	if isHealthyProbeHTTPStatus(resp.StatusCode) {
		return ip.String(), time.Since(start).Milliseconds(), "", true
	}
	return "", 0, fmt.Sprintf("HTTP %d от %s", resp.StatusCode, ip), false
}

// SetSpotifyUnlock toggles Smart-DoH SNI-proxy routing for Spotify Desktop & Web login/API domains.
func (s *LocalServer) SetSpotifyUnlock(enabled bool) {
	if s == nil {
		return
	}
	prev := s.spotifyUnlock.Swap(enabled)
	s.spotifyMu.Lock()
	s.spotifyStatus.Enabled = enabled
	s.spotifyMu.Unlock()
	if prev != enabled {
		s.flushAICache()
	}
}

// ActiveSpotifyStatus returns the currently selected live Spotify Smart-DoH SNI-proxy status.
func (s *LocalServer) ActiveSpotifyStatus() AIProviderStatus {
	if s == nil {
		return AIProviderStatus{}
	}
	s.spotifyMu.RLock()
	defer s.spotifyMu.RUnlock()
	st := s.spotifyStatus
	st.Enabled = s.spotifyUnlock.Load()
	return st
}

// RefreshSpotifyUpstream probes Spotify Smart-DoH candidates end-to-end in parallel, verifying that
// accounts.spotify.com/en/login responds without redirecting to /why-not-available/, and selecting
// the fastest healthy proxy within the grace window.
func (s *LocalServer) RefreshSpotifyUpstream(ctx context.Context) {
	if s == nil || !s.spotifyUnlock.Load() {
		return
	}
	if !s.spotifyRefreshing.CompareAndSwap(false, true) {
		return
	}
	defer s.spotifyRefreshing.Store(false)

	winner, found, failures := s.pickFastestHealthySNI(ctx, spotifySmartDoHCandidates, func(pCtx context.Context, c aiUpstreamCandidate) sniProbeOutcome {
		var (
			ip     string
			latMs  int64
			reason string
			ok     bool
		)
		if s.probeSpotifyDoHHook != nil {
			ip, latMs, reason, ok = s.probeSpotifyDoHHook(pCtx, c.URL)
		} else {
			ip, latMs, reason, ok = s.probeSpotifyUpstream(pCtx, c.URL)
		}
		return sniProbeOutcome{cand: c, ip: ip, latMs: latMs, reason: reason, ok: ok}
	})
	if ctx.Err() != nil {
		return
	}
	for _, f := range failures {
		log.Printf("[dns] Spotify: кандидат %s пропущен (%s)", f.cand.Name, f.reason)
	}
	if found {
		s.setActiveSpotify(winner.cand.URL, AIProviderStatus{
			Enabled:  s.spotifyUnlock.Load(),
			Checked:  true,
			Provider: winner.cand.Name,
			ProxyIP:  winner.ip,
			PingMs:   winner.latMs,
		})
		log.Printf("[dns] Spotify: выбран живой SNI-прокси %s (%s, %d ms) для входа/API (музыка, обложки и AP:4070 идут напрямую)", winner.cand.Name, winner.ip, winner.latMs)
		return
	}

	s.setActiveSpotify("", AIProviderStatus{
		Enabled: s.spotifyUnlock.Load(),
		Checked: true,
	})
	log.Printf("[dns] Spotify: SNI-прокси временно недоступны — используется обычный DoH")
}

func (s *LocalServer) setActiveSpotify(url string, st AIProviderStatus) {
	s.spotifyMu.Lock()
	changed := s.spotifyActiveURL != url || s.spotifyStatus.ProxyIP != st.ProxyIP
	s.spotifyActiveURL = url
	s.spotifyStatus = st
	s.spotifyConsecFails = 0
	s.spotifyEpoch.Add(1)
	s.spotifyMu.Unlock()
	if changed {
		s.flushAICache()
	}
}

// RefreshSpotifyUpstreamPeriodic verifies the currently pinned Spotify SNI-proxy IP directly and
// only fails over after 2 consecutive failures (pausing during synthesis or active games).
func (s *LocalServer) RefreshSpotifyUpstreamPeriodic(ctx context.Context) {
	if s == nil || !s.spotifyUnlock.Load() {
		return
	}
	if s.IsBusy != nil && s.IsBusy() {
		return
	}
	if s.IsGameRunning != nil && s.IsGameRunning() != "" {
		return
	}

	s.spotifyMu.RLock()
	activeURL := s.spotifyActiveURL
	proxyIP := s.spotifyStatus.ProxyIP
	epoch := s.spotifyEpoch.Load()
	s.spotifyMu.RUnlock()

	if activeURL != "" && proxyIP != "" {
		if ip := net.ParseIP(proxyIP).To4(); ip != nil {
			pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			_, latMs, _, ok := s.verifySpotifyProxyIP(pCtx, ip)
			cancel()
			if ctx.Err() != nil || s.spotifyEpoch.Load() != epoch {
				return
			}
			if ok {
				s.spotifyMu.Lock()
				if s.spotifyEpoch.Load() == epoch {
					s.spotifyConsecFails = 0
					s.spotifyStatus.PingMs = latMs
					s.spotifyStatus.Checked = true
				}
				s.spotifyMu.Unlock()
				return
			}
			s.spotifyMu.Lock()
			if s.spotifyEpoch.Load() != epoch {
				s.spotifyMu.Unlock()
				return
			}
			s.spotifyConsecFails++
			fails := s.spotifyConsecFails
			s.spotifyMu.Unlock()
			if fails < 2 {
				return
			}
		}
	}
	if ctx.Err() != nil || s.spotifyEpoch.Load() != epoch {
		return
	}
	s.RefreshSpotifyUpstream(ctx)
}

func (s *LocalServer) isSpotifyDegraded() bool {
	s.spotifyMu.RLock()
	defer s.spotifyMu.RUnlock()
	if !s.spotifyUnlock.Load() {
		return false
	}
	return s.spotifyStatus.Checked && strings.TrimSpace(s.spotifyStatus.ProxyIP) == ""
}

func (s *LocalServer) probeSpotifyUpstream(ctx context.Context, dohURL string) (string, int64, string, bool) {
	if s.Resolver == nil {
		return "", 0, "resolver не инициализирован", false
	}
	pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	qA, err := encodeDNSQuery("accounts.spotify.com", TypeA)
	if err != nil {
		cancel()
		return "", 0, err.Error(), false
	}
	respWire, err := s.Resolver.doDoHPost(pCtx, dohURL, qA)
	cancel()
	if err != nil {
		return "", 0, "DoH: " + err.Error(), false
	}
	ips, _, err := decodeDNSResponse(respWire)
	if err != nil || len(ips) == 0 {
		return "", 0, "пустой A-ответ", false
	}
	var lastReason string
	for _, rawIP := range ips {
		targetIP := rawIP.To4()
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				return "", 0, ctx.Err().Error(), false
			}
			if attempt > 0 {
				timer := time.NewTimer(150 * time.Millisecond)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return "", 0, ctx.Err().Error(), false
				}
			}
			aCtx, aCancel := context.WithTimeout(ctx, 6500*time.Millisecond)
			ip, latMs, reason, ok := s.verifySpotifyProxyIP(aCtx, targetIP)
			aCancel()
			if ok {
				return ip, latMs, "", true
			}
			lastReason = reason
			if strings.Contains(reason, "Fastly") || strings.Contains(reason, "Spotify") || strings.Contains(reason, "некорректный IP") {
				break
			}
		}
	}
	return "", 0, lastReason, false
}

// isDirectSpotifyOrFastlyIP detects direct Fastly/Spotify/GCP IPs that are NOT SNI proxies.
func isDirectSpotifyOrFastlyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// Fastly prefixes (151.101.*, 146.75.*, 199.232.*) and Spotify/GCP AP/API prefixes (35.186.*, 34.*, 104.199.*)
	return (v4[0] == 151 && v4[1] == 101) ||
		(v4[0] == 146 && v4[1] == 75) ||
		(v4[0] == 199 && v4[1] == 232) ||
		(v4[0] == 35 && v4[1] == 186) ||
		v4[0] == 34 ||
		(v4[0] == 104 && v4[1] == 199)
}

func (s *LocalServer) verifySpotifyProxyIP(ctx context.Context, ip net.IP) (string, int64, string, bool) {
	if s.probeSpotifyIPHook != nil {
		return s.probeSpotifyIPHook(ctx, ip)
	}
	ip4 := ip.To4()
	if ip4 == nil || isSinkholedOrInvalidPublicIP(ip4) {
		return "", 0, fmt.Sprintf("некорректный IP %v", ip), false
	}
	if isDirectSpotifyOrFastlyIP(ip4) {
		return "", 0, fmt.Sprintf("прямой Fastly/Spotify IP %s (не прокси)", ip4), false
	}

	start := time.Now()
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		IdleConnTimeout:   10 * time.Second,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "accounts.spotify.com"},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp", net.JoinHostPort(ip4.String(), "443"))
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   6500 * time.Millisecond,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://accounts.spotify.com/en/login", nil)
	if err != nil {
		return "", 0, err.Error(), false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Sprintf("TLS %s: %v", ip4, err), false
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 512))
	if reason, ok := evaluateSpotifyProbeResponse(resp.StatusCode, resp.Header.Get("Location"), ip4.String()); ok {
		return ip4.String(), time.Since(start).Milliseconds(), "", true
	} else {
		return "", 0, reason, false
	}
}

func evaluateSpotifyProbeResponse(statusCode int, location, ipStr string) (string, bool) {
	if statusCode == http.StatusOK {
		return "", true
	}
	if statusCode >= 300 && statusCode < 400 {
		if strings.Contains(strings.ToLower(location), "why-not-available") {
			return fmt.Sprintf("геоблок Spotify (%s -> why-not-available)", ipStr), false
		}
		return "", true
	}
	return fmt.Sprintf("HTTP %d от %s", statusCode, ipStr), false
}

// ActiveTelegramWebFallbackIP returns the active verified official Telegram edge IP rescue override, or "".
func (s *LocalServer) ActiveTelegramWebFallbackIP() string {
	if s == nil {
		return ""
	}
	s.tgWebMu.RLock()
	defer s.tgWebMu.RUnlock()
	return s.tgWebFallbackIP
}

func (s *LocalServer) flushTelegramWebCache() {
	s.cacheMu.Lock()
	for k, ent := range s.cache {
		if isTelegramWebDomain(k.qname) {
			s.cacheBytes -= len(ent.wire)
			if s.cacheBytes < 0 {
				s.cacheBytes = 0
			}
			delete(s.cache, k)
		}
	}
	s.cacheMu.Unlock()
	s.notifyCacheFlushed()
}

func (s *LocalServer) probeTelegramWebIP(ctx context.Context, ipStr string) (int64, bool) {
	if s.probeTGWebHook != nil {
		return s.probeTGWebHook(ctx, ipStr)
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
		return 0, false
	}
	start := time.Now()
	tr := &http.Transport{
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		IdleConnTimeout:   5 * time.Second,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "telegram.org"},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   3500 * time.Millisecond,
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://telegram.org/js/telegram-web-app.js", nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return time.Since(start).Milliseconds(), true
	}
	return 0, false
}

// RefreshTelegramWebFallback checks whether normal DNS IP for telegram.org works directly; only if it is
// unreachable (e.g. ISP TCP-SYN blackhole on 149.154.167.99) does it activate a verified official Telegram edge IP.
func (s *LocalServer) RefreshTelegramWebFallback(ctx context.Context) {
	if s == nil {
		return
	}
	if s.IsGameRunning != nil && s.IsGameRunning() != "" {
		return
	}
	if !s.tgWebRefreshing.CompareAndSwap(false, true) {
		return
	}
	defer s.tgWebRefreshing.Store(false)

	primaryIP := "149.154.167.99"
	if s.Resolver != nil {
		pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		if res, err := s.Resolver.Resolve(pCtx, "telegram.org", false); err == nil && res != nil {
			for _, rip := range res.IPs {
				if v4 := rip.To4(); v4 != nil && !isSinkholedOrInvalidPublicIP(v4) {
					primaryIP = v4.String()
					break
				}
			}
		}
		cancel()
	}

	if ctx.Err() != nil {
		return
	}
	if _, ok := s.probeTelegramWebIP(ctx, primaryIP); ok {
		s.tgWebMu.Lock()
		changed := s.tgWebFallbackIP != ""
		s.tgWebFallbackIP = ""
		s.tgWebChecked = true
		s.tgWebFailed = false
		s.tgWebMu.Unlock()
		if changed {
			s.flushTelegramWebCache()
		}
		return
	}

	for _, candIP := range telegramWebFallbackIPs {
		if ctx.Err() != nil {
			return
		}
		if candIP == primaryIP {
			continue
		}
		for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
			if latMs, ok := s.probeTelegramWebIP(ctx, candIP); ok {
				s.tgWebMu.Lock()
				changed := s.tgWebFallbackIP != candIP
				s.tgWebFallbackIP = candIP
				s.tgWebChecked = true
				s.tgWebFailed = false
				s.tgWebMu.Unlock()
				if changed {
					s.flushTelegramWebCache()
					log.Printf("[dns] Telegram Mini-Apps/Web: основной IP %s недоступен — активирован официальный узел %s (%d ms) для telegram.org / t.me / web.telegram.org + DC2/DC4 WebSocket", primaryIP, candIP, latMs)
				}
				return
			}
		}
	}

	if ctx.Err() != nil {
		return
	}
	s.tgWebMu.Lock()
	changed := s.tgWebFallbackIP != ""
	s.tgWebFallbackIP = ""
	s.tgWebChecked = true
	s.tgWebFailed = true
	s.tgWebMu.Unlock()
	if changed {
		s.flushTelegramWebCache()
	}
}

// ActiveAIStatus returns the currently selected live AI Smart-DoH SNI-proxy status.
func (s *LocalServer) ActiveAIStatus() AIProviderStatus {
	if s == nil {
		return AIProviderStatus{}
	}
	s.aiMu.RLock()
	defer s.aiMu.RUnlock()
	st := s.aiStatus
	if st.ProxyIP == "" && s.geminiProxyIP != "" {
		st.ProxyIP = s.geminiProxyIP
	}
	st.Enabled = s.aiUnlock.Load()
	return st
}

// RefreshAIUpstream probes all configured AI Smart-DoH candidates end-to-end (rejecting Google /sorry/
// redirects and HTTP 429 rate-limits!) and activates the first healthy SNI proxy (with optional Gemini split-pinning).
func (s *LocalServer) RefreshAIUpstream(ctx context.Context) {
	s.refreshAIInternal(ctx, false)
}

// RotateAIUpstream actively rotates away from the currently pinned AI/Gemini SNI-proxy IP(s).
func (s *LocalServer) RotateAIUpstream(ctx context.Context) {
	s.refreshAIInternal(ctx, true)
}

func reorderAICandidates(cands []aiUpstreamCandidate, activeProvider string) []aiUpstreamCandidate {
	if activeProvider == "" || len(cands) <= 1 {
		return cands
	}
	base := strings.TrimSpace(strings.TrimSuffix(activeProvider, " (ChatGPT)"))
	if idx := strings.Index(base, "+"); idx > 0 {
		base = strings.TrimSpace(base[:idx])
	}
	start := -1
	for i, c := range cands {
		if c.Name == base {
			start = (i + 1) % len(cands)
			break
		}
	}
	if start <= 0 {
		return cands
	}
	out := make([]aiUpstreamCandidate, 0, len(cands))
	out = append(out, cands[start:]...)
	out = append(out, cands[:start]...)
	return out
}

func (s *LocalServer) dohSupportsClaude(ctx context.Context, dohURL string) bool {
	if s.Resolver == nil {
		return false
	}
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	qA, err := encodeDNSQuery("claude.ai", TypeA)
	if err != nil {
		return false
	}
	respWire, err := s.Resolver.doDoHPost(pCtx, dohURL, qA)
	if err != nil {
		return false
	}
	ips, _, err := decodeDNSResponse(respWire)
	if err != nil || len(ips) == 0 {
		return false
	}
	ip := ips[0].To4()
	return ip != nil && !isSinkholedOrInvalidPublicIP(ip)
}

type aiProbeCandidateResult struct {
	cand  aiUpstreamCandidate
	ip    string
	latMs int64
	ok    bool
}

func (s *LocalServer) effectiveHedgeDelay() time.Duration {
	if s == nil || s.dohHedgeDelay == 0 {
		return defaultDoHHedgeDelay
	}
	if s.dohHedgeDelay < 0 {
		return 0
	}
	return s.dohHedgeDelay
}

func (s *LocalServer) effectiveSNIGraceWindow() time.Duration {
	if s == nil || s.sniGraceWindow == 0 {
		return defaultSNIGraceWindow
	}
	if s.sniGraceWindow < 0 {
		return 0
	}
	return s.sniGraceWindow
}

// pickFastestHealthySNI probes all candidates concurrently and waits up to sniGraceWindow after
// the first healthy reply arrives, canceling remaining stragglers and picking the candidate that
// minimizes latMs + idx*35 (fastest healthy proxy with a 35 ms priority tie-breaker).
func (s *LocalServer) pickFastestHealthySNI(ctx context.Context, cands []aiUpstreamCandidate, probe func(ctx context.Context, c aiUpstreamCandidate) sniProbeOutcome) (sniProbeOutcome, bool, []sniProbeOutcome) {
	if len(cands) == 0 || ctx.Err() != nil {
		return sniProbeOutcome{}, false, nil
	}
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type indexedOutcome struct {
		idx int
		out sniProbeOutcome
	}
	ch := make(chan indexedOutcome, len(cands))
	for i, cand := range cands {
		go func(idx int, c aiUpstreamCandidate) {
			var out sniProbeOutcome
			if subCtx.Err() == nil {
				out = probe(subCtx, c)
				if out.cand.URL == "" {
					out.cand = c
				}
			}
			ch <- indexedOutcome{idx: idx, out: out}
		}(i, cand)
	}

	grace := s.effectiveSNIGraceWindow()
	var (
		best      sniProbeOutcome
		bestScore int64
		hasBest   bool
		graceT    *time.Timer
		graceCh   <-chan time.Time
		failures  []sniProbeOutcome
	)
	stopGrace := func() {
		if graceT != nil {
			graceT.Stop()
			graceT = nil
			graceCh = nil
		}
	}
	defer stopGrace()

	for completed := 0; completed < len(cands); {
		select {
		case <-ctx.Done():
			return sniProbeOutcome{}, false, nil
		case <-graceCh:
			cancel()
			return best, hasBest, failures
		case ev := <-ch:
			completed++
			if ev.out.ok {
				score := ev.out.latMs + int64(ev.idx)*35
				if !hasBest || score < bestScore {
					best = ev.out
					bestScore = score
					hasBest = true
				}
				if graceT == nil {
					if grace <= 0 {
						cancel()
						return best, true, failures
					}
					graceT = time.NewTimer(grace)
					graceCh = graceT.C
				}
			} else {
				failures = append(failures, ev.out)
			}
		}
	}
	if ctx.Err() != nil {
		return sniProbeOutcome{}, false, nil
	}
	if hasBest {
		return best, true, failures
	}
	return sniProbeOutcome{}, false, failures
}

func (s *LocalServer) pickFirstParallelAI(ctx context.Context, cands []aiUpstreamCandidate, host, path, avoidIP string, requireClaude bool) (aiProbeCandidateResult, bool) {
	winner, found, _ := s.pickFastestHealthySNI(ctx, cands, func(subCtx context.Context, c aiUpstreamCandidate) sniProbeOutcome {
		var (
			ip    string
			latMs int64
			ok    bool
		)
		if s.probeAIUpstreamHook != nil {
			ip, latMs, ok = s.probeAIUpstreamHook(subCtx, c.URL, host, path, avoidIP, requireClaude)
		} else {
			ip, latMs, ok = s.probeAIUpstream(subCtx, c.URL, host, path, avoidIP)
			if ok && requireClaude && !s.dohSupportsClaude(subCtx, c.URL) {
				ok = false
			}
		}
		return sniProbeOutcome{cand: c, ip: ip, latMs: latMs, ok: ok}
	})
	if !found {
		return aiProbeCandidateResult{}, false
	}
	return aiProbeCandidateResult{cand: winner.cand, ip: winner.ip, latMs: winner.latMs, ok: true}, true
}

func baseAIProviderName(provider string) string {
	base := strings.TrimSpace(provider)
	base = strings.TrimSuffix(base, " (ChatGPT)")
	base = strings.TrimSuffix(base, " (Gemini)")
	if idx := strings.Index(base, "+"); idx > 0 {
		base = strings.TrimSpace(base[:idx])
	}
	return strings.TrimSpace(base)
}

func (s *LocalServer) probeGeminiUDP(ctx context.Context, udpAddr, avoidIP string) (string, int64, bool) {
	qA, err := encodeDNSQuery("gemini.google.com", TypeA)
	if err != nil {
		return "", 0, false
	}
	respWire, err := forwardRawUDP(ctx, qA, udpAddr, s.boundIfIdx())
	if err != nil {
		return "", 0, false
	}
	ips, _, err := decodeDNSResponse(respWire)
	if err != nil || len(ips) == 0 {
		return "", 0, false
	}
	for _, rawIP := range ips {
		ip := rawIP.To4()
		if ip == nil || isSinkholedOrInvalidPublicIP(ip) || isDirectGoogleIP(ip) {
			continue
		}
		ipStr := ip.String()
		if avoidIP != "" && ipStr == avoidIP {
			continue
		}
		if latMs, ok := s.probeDirectAIProxyIP(ctx, ipStr, "gemini.google.com", "/app"); ok {
			return ipStr, latMs, true
		}
	}
	return "", 0, false
}

// findCleanGeminiProxy probes xbox-dns.ru (DoH + UDP fallback) and all AI Smart-DoH nodes
// for a clean /sorry/-free, non-timing-out Gemini SNI proxy, strictly skipping avoidIP.
func (s *LocalServer) findCleanGeminiProxy(ctx context.Context, avoidIP string) (name, ip string, latMs int64, ok bool) {
	if s.findGeminiHook != nil {
		return s.findGeminiHook(ctx, avoidIP)
	}
	geminiCands := append([]aiUpstreamCandidate{{Name: "xbox-dns.ru", URL: "https://xbox-dns.ru/dns-query"}}, aiSmartDoHCandidates...)
	if res, found := s.pickFirstParallelAI(ctx, geminiCands, "gemini.google.com", "/app", avoidIP, false); found {
		return res.cand.Name, res.ip, res.latMs, true
	}
	for _, udpAddr := range twitchUDPFallbacks {
		if ctx.Err() != nil {
			return "", "", 0, false
		}
		if uIP, uLat, uOK := s.probeGeminiUDP(ctx, udpAddr, avoidIP); uOK {
			return "xbox-dns-udp", uIP, uLat, true
		}
	}
	return "", "", 0, false
}

// healGeminiUpstream switches ONLY Gemini to a verified clean SNI proxy while keeping active
// Claude/ChatGPT routing completely uninterrupted.
func (s *LocalServer) healGeminiUpstream(ctx context.Context, badIP string) bool {
	if s == nil || !s.aiUnlock.Load() {
		return false
	}
	if !s.geminiHealing.CompareAndSwap(false, true) {
		return false
	}
	defer s.geminiHealing.Store(false)

	startEpoch := s.aiEpoch.Load()
	gemName, gemIP, gemLat, ok := s.findCleanGeminiProxy(ctx, strings.TrimSpace(badIP))
	if !ok || gemIP == "" || ctx.Err() != nil {
		return false
	}

	s.aiMu.Lock()
	if s.aiEpoch.Load() != startEpoch {
		s.aiMu.Unlock()
		return false
	}
	mainURL := s.aiActiveURL
	mainIP := strings.TrimSpace(s.aiStatus.ProxyIP)
	mainName := baseAIProviderName(s.aiStatus.Provider)

	label := gemName + " (Gemini)"
	pinGemIP := gemIP
	pinGemName := gemName
	if mainIP != "" && mainName != "" {
		if gemIP == mainIP {
			label = mainName
			pinGemIP = ""
			pinGemName = ""
		} else {
			label = mainName + " + " + gemName
		}
	}

	changed := s.aiActiveURL != mainURL || s.aiStatus.ProxyIP != mainIP || s.geminiProxyIP != pinGemIP
	s.aiActiveURL = mainURL
	s.aiStatus = AIProviderStatus{
		Enabled:  s.aiUnlock.Load(),
		Checked:  true,
		Provider: label,
		ProxyIP:  mainIP,
		PingMs:   gemLat,
	}
	s.geminiProxyIP = pinGemIP
	s.geminiProvider = pinGemName
	s.aiConsecFails = 0
	s.aiEpoch.Add(1)
	s.aiMu.Unlock()
	if changed {
		s.flushAICache()
	}

	if badIP != "" {
		log.Printf("[dns] AI Unlock: автопереключение Gemini после сбоя (%s) -> %s (%s, %d ms) — Claude/ChatGPT без разрыва", badIP, gemName, gemIP, gemLat)
	} else {
		log.Printf("[dns] AI Unlock: Gemini восстановлен на чистый SNI-прокси %s (%s, %d ms)", gemName, gemIP, gemLat)
	}
	return true
}

func (s *LocalServer) isAIDegraded() bool {
	s.aiMu.RLock()
	defer s.aiMu.RUnlock()
	if !s.aiUnlock.Load() {
		return false
	}
	if s.aiStatus.ProxyIP == "" && s.geminiProxyIP == "" {
		return true
	}
	if s.aiActiveURL == "" || strings.Contains(s.aiStatus.Provider, "(Gemini)") {
		return true
	}
	return s.geminiProxyIP == "" && strings.Contains(s.aiStatus.Provider, "(ChatGPT)")
}

func (s *LocalServer) refreshAIInternal(ctx context.Context, rotate bool) {
	if s == nil || !s.aiUnlock.Load() {
		return
	}
	if !s.aiRefreshing.CompareAndSwap(false, true) {
		return
	}
	defer s.aiRefreshing.Store(false)

	s.aiMu.RLock()
	curProvider := s.aiStatus.Provider
	avoidIP := ""
	avoidGeminiIP := ""
	if rotate {
		avoidIP = strings.TrimSpace(s.aiStatus.ProxyIP)
		avoidGeminiIP = strings.TrimSpace(s.geminiProxyIP)
	}
	s.aiMu.RUnlock()

	cands := aiSmartDoHCandidates
	if rotate {
		cands = reorderAICandidates(aiSmartDoHCandidates, curProvider)
	}

	// Probe all candidates concurrently (keeping priority order!) so dead providers never stall startup for 18s:
	// - Stage 1 checks full-AI providers for clean /sorry/-free Gemini + Claude
	// - Simultaneously pre-probes xbox-dns.ru for clean Gemini split-pinning and main providers for ChatGPT+Claude
	geminiCands := append([]aiUpstreamCandidate{{Name: "xbox-dns.ru", URL: "https://xbox-dns.ru/dns-query"}}, cands...)
	gemAvoid := avoidGeminiIP
	if gemAvoid == "" {
		gemAvoid = avoidIP
	}

	var (
		fullRes aiProbeCandidateResult
		fullOK  bool
		mainRes aiProbeCandidateResult
		mainOK  bool
		gemRes  aiProbeCandidateResult
		gemOK   bool
		wg      sync.WaitGroup
	)
	stageCtx, stageCancel := context.WithCancel(ctx)
	defer stageCancel()
	wg.Add(3)
	go func() {
		defer wg.Done()
		fullRes, fullOK = s.pickFirstParallelAI(stageCtx, cands, "gemini.google.com", "/app", avoidIP, true)
		if fullOK {
			stageCancel()
		}
	}()
	go func() {
		defer wg.Done()
		mainRes, mainOK = s.pickFirstParallelAI(stageCtx, cands, "chatgpt.com", "/", avoidIP, true)
	}()
	go func() {
		defer wg.Done()
		gemRes, gemOK = s.pickFirstParallelAI(stageCtx, geminiCands, "gemini.google.com", "/app", gemAvoid, false)
	}()
	wg.Wait()

	if fullOK && ctx.Err() == nil {
		s.setActiveAI(fullRes.cand.URL, AIProviderStatus{
			Enabled:  s.aiUnlock.Load(),
			Checked:  true,
			Provider: fullRes.cand.Name,
			ProxyIP:  fullRes.ip,
			PingMs:   fullRes.latMs,
		}, "", "")
		log.Printf("[dns] AI Unlock: выбран чистый SNI-прокси %s (%s, %d ms) для Gemini/Claude/ChatGPT", fullRes.cand.Name, fullRes.ip, fullRes.latMs)
		return
	}

	// Retry without avoidIP on rotation if no alternative candidate survived
	if !mainOK && avoidIP != "" && ctx.Err() == nil {
		mainRes, mainOK = s.pickFirstParallelAI(ctx, cands, "chatgpt.com", "/", "", true)
	}
	if !gemOK && ctx.Err() == nil {
		for _, udpAddr := range twitchUDPFallbacks {
			if uIP, uLat, uOK := s.probeGeminiUDP(ctx, udpAddr, gemAvoid); uOK {
				gemRes = aiProbeCandidateResult{cand: aiUpstreamCandidate{Name: "xbox-dns-udp"}, ip: uIP, latMs: uLat, ok: true}
				gemOK = true
				break
			}
		}
	}
	if !gemOK && gemAvoid != "" && ctx.Err() == nil {
		gemRes, gemOK = s.pickFirstParallelAI(ctx, geminiCands, "gemini.google.com", "/app", "", false)
	}

	mainURL, mainName, mainIP, mainLat := "", "", "", int64(0)
	if mainOK {
		mainURL, mainName, mainIP, mainLat = mainRes.cand.URL, mainRes.cand.Name, mainRes.ip, mainRes.latMs
	}
	gemName, gemIP, gemLat := "", "", int64(0)
	if gemOK {
		gemName, gemIP, gemLat = gemRes.cand.Name, gemRes.ip, gemRes.latMs
	}

	if mainURL != "" || gemIP != "" {
		label := mainName
		if gemIP != "" && mainName != "" {
			label = mainName + " + " + gemName
		} else if gemIP != "" {
			label = gemName + " (Gemini)"
		} else {
			label = mainName + " (ChatGPT)"
		}
		lat := mainLat
		if gemIP != "" && gemLat > 0 {
			lat = gemLat
		}
		s.setActiveAI(mainURL, AIProviderStatus{
			Enabled:  s.aiUnlock.Load(),
			Checked:  true,
			Provider: label,
			ProxyIP:  mainIP,
			PingMs:   lat,
		}, gemIP, gemName)
		if gemIP != "" && mainIP != "" {
			log.Printf("[dns] AI Unlock: Gemini выделен на чистый SNI-прокси %s (%s, %d ms) без /sorry/, Claude/ChatGPT -> %s (%s)", gemName, gemIP, gemLat, mainName, mainIP)
		} else if gemIP != "" {
			log.Printf("[dns] AI Unlock: выбран чистый Gemini SNI-прокси %s (%s, %d ms)", gemName, gemIP, gemLat)
		} else {
			log.Printf("[dns] AI Unlock: Gemini-прокси недоступны, выбран резерв %s (%s, %d ms)", mainName, mainIP, mainLat)
		}
		return
	}

	if ctx.Err() != nil {
		return
	}
	// No healthy SNI proxy found — disable dead-IP hijacking so browser doesn't time out endlessly
	s.setActiveAI("", AIProviderStatus{
		Enabled: s.aiUnlock.Load(),
		Checked: true,
	}, "", "")
	log.Printf("[dns] AI Unlock: все публичные SNI-прокси временно недоступны — используется обычный DoH")
}

func (s *LocalServer) setActiveAI(url string, st AIProviderStatus, geminiIP, geminiProv string) {
	s.aiMu.Lock()
	changed := s.aiActiveURL != url || s.aiStatus.ProxyIP != st.ProxyIP || s.geminiProxyIP != geminiIP
	s.aiActiveURL = url
	s.aiStatus = st
	s.geminiProxyIP = geminiIP
	s.geminiProvider = geminiProv
	s.aiConsecFails = 0
	s.aiEpoch.Add(1)
	s.aiMu.Unlock()
	if changed {
		s.flushAICache()
	}
}

func (s *LocalServer) probeDirectAIProxyIP(ctx context.Context, ipStr, host, path string) (int64, bool) {
	if s.probeDirectAIHook != nil {
		return s.probeDirectAIHook(ctx, ipStr, host, path)
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
		return 0, false
	}
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	start := time.Now()
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		IdleConnTimeout:   10 * time.Second,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3500 * time.Millisecond, Control: netif.ControlBindPublicDial(s.boundIfIdx())}).DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), "443"))
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, fmt.Sprintf("https://%s%s", host, path), nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if isGoogleSorryOrRateLimited(resp, body) {
		return 0, false
	}
	if isHealthyProbeHTTPStatus(resp.StatusCode) {
		return time.Since(start).Milliseconds(), true
	}
	return 0, false
}

// isHealthyProbeHTTPStatus accepts normal app responses and rejects proxy/geo/missing errors.
func isHealthyProbeHTTPStatus(code int) bool {
	return code >= 200 && code < 500 && code != http.StatusNotFound && code != http.StatusProxyAuthRequired && code != http.StatusMisdirectedRequest && code != http.StatusUnavailableForLegalReasons
}

// RefreshAIUpstreamPeriodic checks the currently pinned AI/Gemini SNI-proxy IP(s) directly (anti-ban stickiness).
// If Gemini times out or hits /sorry/ while Claude/ChatGPT remain healthy on the main proxy (or if Gemini was
// previously degraded in "(ChatGPT)" mode), it immediately split-pins Gemini onto a clean proxy without disrupting Claude/ChatGPT.
func (s *LocalServer) RefreshAIUpstreamPeriodic(ctx context.Context) {
	if s == nil || !s.aiUnlock.Load() {
		return
	}
	if s.IsBusy != nil && s.IsBusy() {
		return
	}
	if s.IsGameRunning != nil && s.IsGameRunning() != "" {
		return
	}

	s.aiMu.RLock()
	activeURL := s.aiActiveURL
	proxyIP := strings.TrimSpace(s.aiStatus.ProxyIP)
	geminiIP := strings.TrimSpace(s.geminiProxyIP)
	provider := s.aiStatus.Provider
	epoch := s.aiEpoch.Load()
	s.aiMu.RUnlock()

	if (activeURL != "" && proxyIP != "") || geminiIP != "" {
		mainOK := activeURL != "" && proxyIP != ""
		gemOK := true
		var latMs int64

		// 1. Check main proxy (ChatGPT/Claude) when active
		if activeURL != "" && proxyIP != "" {
			if geminiIP != "" || strings.Contains(provider, "(ChatGPT)") {
				ml, ok := s.probeDirectAIProxyIP(ctx, proxyIP, "chatgpt.com", "/")
				mainOK = ok
				if ok {
					latMs = ml
				}
			} else {
				// Unified single proxy serving Gemini + Claude + ChatGPT: test Gemini directly first.
				gl, ok := s.probeDirectAIProxyIP(ctx, proxyIP, "gemini.google.com", "/app")
				if ok {
					latMs = gl
				} else {
					gemOK = false
					// Verify whether Claude/ChatGPT still work on this IP so we can split-pin ONLY Gemini cleanly!
					if ml, chatOK := s.probeDirectAIProxyIP(ctx, proxyIP, "chatgpt.com", "/"); chatOK {
						mainOK = true
						latMs = ml
					} else {
						mainOK = false
					}
				}
			}
		}

		// 2. Check dedicated Gemini proxy or degraded "(ChatGPT)" state
		if geminiIP != "" {
			if gl, ok := s.probeDirectAIProxyIP(ctx, geminiIP, "gemini.google.com", "/app"); ok {
				latMs = gl
			} else {
				gemOK = false
			}
		} else if strings.Contains(provider, "(ChatGPT)") {
			// Previously degraded (no Gemini proxy pinned) -> actively recover Gemini now!
			gemOK = false
		}

		// Targeted instant failover for Gemini when main AI (Claude/ChatGPT) is still healthy
		if !gemOK && mainOK && proxyIP != "" {
			if ctx.Err() != nil || s.aiEpoch.Load() != epoch {
				return
			}
			badGemIP := geminiIP
			if badGemIP == "" {
				badGemIP = proxyIP
			}
			if s.healGeminiUpstream(ctx, badGemIP) {
				return
			}
			// Keep working Claude/ChatGPT untouched if all Gemini candidates are transiently unreachable
			if strings.Contains(provider, "(ChatGPT)") {
				return
			}
		}

		if ctx.Err() != nil || s.aiEpoch.Load() != epoch {
			return
		}
		if mainOK && gemOK {
			s.aiMu.Lock()
			if s.aiEpoch.Load() == epoch {
				s.aiConsecFails = 0
				if latMs > 0 {
					s.aiStatus.PingMs = latMs
				}
				s.aiStatus.Checked = true
			}
			s.aiMu.Unlock()
			return
		}
		s.aiMu.Lock()
		if s.aiEpoch.Load() != epoch {
			s.aiMu.Unlock()
			return
		}
		s.aiConsecFails++
		fails := s.aiConsecFails
		s.aiMu.Unlock()
		if fails < 2 {
			return
		}
	}
	if ctx.Err() != nil || s.aiEpoch.Load() != epoch {
		return
	}
	s.RefreshAIUpstream(ctx)
}

func (s *LocalServer) isTwitchDegraded() bool {
	s.twitchMu.RLock()
	defer s.twitchMu.RUnlock()
	if !s.twitchUnlock.Load() {
		return false
	}
	return s.twitchStatus.Checked && strings.TrimSpace(s.twitchStatus.ProxyIP) == ""
}

func (s *LocalServer) isTelegramWebDegraded() bool {
	s.tgWebMu.RLock()
	defer s.tgWebMu.RUnlock()
	return s.tgWebChecked && s.tgWebFailed
}

// RunAIRefreshLoop verifies pinned AI/Twitch SNI proxies every 10 minutes, and retries every 60 seconds
// while Gemini/AI, Twitch, or Telegram Web is degraded so transient startup misses recover automatically without waiting 10 minutes.
func (s *LocalServer) RunAIRefreshLoop(ctx context.Context) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	lastFullCheck := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if (s.IsBusy != nil && s.IsBusy()) || (s.IsGameRunning != nil && s.IsGameRunning() != "") {
				continue
			}
			if now.Sub(lastFullCheck) >= 10*time.Minute {
				lastFullCheck = now
				if s.aiUnlock.Load() {
					s.RefreshAIUpstreamPeriodic(ctx)
				}
				if s.twitchUnlock.Load() {
					s.RefreshTwitchUpstreamPeriodic(ctx)
				}
				if s.spotifyUnlock.Load() {
					s.RefreshSpotifyUpstreamPeriodic(ctx)
				}
				s.RefreshTelegramWebFallback(ctx)
			} else {
				if s.aiUnlock.Load() && s.isAIDegraded() {
					s.RefreshAIUpstreamPeriodic(ctx)
				}
				if s.isTwitchDegraded() {
					s.RefreshTwitchUpstreamPeriodic(ctx)
				}
				if s.isSpotifyDegraded() {
					s.RefreshSpotifyUpstreamPeriodic(ctx)
				}
				if s.isTelegramWebDegraded() {
					s.RefreshTelegramWebFallback(ctx)
				}
			}
		}
	}
}

func (s *LocalServer) probeAIUpstream(ctx context.Context, dohURL, host, path, avoidIP string) (string, int64, bool) {
	if s.Resolver == nil {
		return "", 0, false
	}
	qA, err := encodeDNSQuery(host, TypeA)
	if err != nil {
		return "", 0, false
	}
	tried := make(map[string]bool, 4)
	if avoidIP != "" {
		tried[avoidIP] = true
	}

	// Up to 3 DNS queries to catch round-robin clean nodes (e.g. magicdns.ru alternates 109.x / 217.x)
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil {
			return "", 0, false
		}
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		respWire, derr := s.Resolver.doDoHPost(pCtx, dohURL, qA)
		cancel()
		if derr != nil {
			return "", 0, false
		}
		ips, _, perr := decodeDNSResponse(respWire)
		if perr != nil || len(ips) == 0 {
			return "", 0, false
		}
		for _, rawIP := range ips {
			ip := rawIP.To4()
			if ip == nil || isSinkholedOrInvalidPublicIP(ip) {
				continue
			}
			if host == "gemini.google.com" && isDirectGoogleIP(ip) {
				continue
			}
			ipStr := ip.String()
			if tried[ipStr] {
				continue
			}
			tried[ipStr] = true
			if latMs, ok := s.probeDirectAIProxyIP(ctx, ipStr, host, path); ok {
				return ipStr, latMs, true
			}
		}
	}
	return "", 0, false
}

func isGoogleSorryOrRateLimited(resp *http.Response, body []byte) bool {
	if resp == nil {
		return true
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.ToLower(resp.Header.Get("Location"))
		if strings.Contains(loc, "/sorry") {
			return true
		}
	}
	if len(body) > 0 {
		bl := strings.ToLower(string(body))
		if strings.Contains(bl, "unusual traffic from your computer network") ||
			strings.Contains(bl, "google.com/sorry") ||
			strings.Contains(bl, "необычный трафик") ||
			strings.Contains(bl, "подозрительный трафик") {
			return true
		}
	}
	return false
}

func isGeminiChatDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, dom := range []string{
		"gemini.google.com",
		"geminiweb-pa.clients6.google.com",
		"robinfrontend-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"proactivebackend-pa.clients6.google.com",
		"assistant-s3-pa.googleapis.com",
		"aistudio.google.com",
		"generativelanguage.googleapis.com",
		"alkalimakersuite-pa.clients6.google.com",
		"webchannel-alkalimakersuite-pa.clients6.google.com",
		"aisandbox-pa.googleapis.com",
		"notebooklm.google.com",
		"notebook.google.com",
		"labs.google",
		"jules.google.com",
		"stitch.withgoogle.com",
		"flow.google.com",
		"usercontent.goog",
	} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

func isDirectGoogleIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return (v4[0] == 142 && (v4[1] == 250 || v4[1] == 251)) ||
		(v4[0] == 172 && v4[1] == 217) ||
		(v4[0] == 216 && v4[1] == 58) ||
		(v4[0] == 74 && v4[1] == 125) ||
		(v4[0] == 64 && v4[1] == 233)
}

func validateLoopbackListenAddr(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid dns listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to bind local dns listener to non-loopback address %q", addr)
	}
	return nil
}

// LocalServerReady reports listener bind results from ListenAndServeReady.
type LocalServerReady struct {
	IPv4OK bool
	IPv6OK bool
	Err    error
}

// ListenAndServe starts serving UDP AND TCP DNS queries on IPv4 (127.0.0.1:53) and best-effort IPv6 ([::1]:53)
// until ctx is cancelled.
func (s *LocalServer) ListenAndServe(ctx context.Context) error {
	return s.ListenAndServeReady(ctx, nil)
}

// ListenAndServeReady binds IPv4 (required) and IPv6 (best-effort) UDP/TCP DNS listeners,
// signals readiness on ready (non-blocking) before entering the serve loop, and runs until ctx is cancelled.
func (s *LocalServer) ListenAndServeReady(ctx context.Context, ready chan<- LocalServerReady) error {
	notify := func(r LocalServerReady) {
		if ready == nil {
			return
		}
		select {
		case ready <- r:
		default:
		}
	}
	if err := validateLoopbackListenAddr(s.ListenAddr); err != nil {
		notify(LocalServerReady{Err: err})
		return err
	}
	if s.ListenAddrV6 != "" {
		if err := validateLoopbackListenAddr(s.ListenAddrV6); err != nil {
			notify(LocalServerReady{Err: err})
			return err
		}
	}
	pc4, err := net.ListenPacket("udp4", s.ListenAddr)
	if err != nil {
		notify(LocalServerReady{Err: err})
		return err
	}
	if s.Resolver != nil {
		s.Resolver.DisableSystemFallback.Store(true)
	}
	s.setServerCtx(ctx)
	defer s.clearServerCtx()
	go func() {
		<-ctx.Done()
		_ = pc4.Close()
	}()

	// TCP-53 listener for large DNS responses (TC=1 truncation fallback: DNSSEC/TXT/HTTPS RRs)
	tcp4OK := false
	if ln4, errTCP := net.Listen("tcp4", s.ListenAddr); errTCP == nil {
		tcp4OK = true
		go func() {
			<-ctx.Done()
			_ = ln4.Close()
		}()
		go s.serveTCPListener(ctx, ln4)
	}

	// Best-effort IPv6 loopback listeners (UDP + TCP) to prevent ISP IPv6 DNS leaks on dual-stack Windows hosts
	v6Active := false
	if s.ListenAddrV6 != "" {
		if pc6, err6 := net.ListenPacket("udp6", s.ListenAddrV6); err6 == nil {
			v6Active = true
			go func() {
				<-ctx.Done()
				_ = pc6.Close()
			}()
			go s.servePacketConn(ctx, pc6)
		}
		if ln6, errTCP6 := net.Listen("tcp6", s.ListenAddrV6); errTCP6 == nil {
			go func() {
				<-ctx.Done()
				_ = ln6.Close()
			}()
			go s.serveTCPListener(ctx, ln6)
		}
	}

	if v6Active {
		log.Printf("[dns] локальный DoH DNS-сервер запущен на %s + %s (UDP/TCP=%v, кеш TTL + защита IPv4/IPv6)", s.ListenAddr, s.ListenAddrV6, tcp4OK)
	} else {
		log.Printf("[dns] локальный DoH DNS-сервер запущен на %s (UDP/TCP=%v, кеш TTL + защита от подмены DNS)", s.ListenAddr, tcp4OK)
	}

	notify(LocalServerReady{IPv4OK: true, IPv6OK: v6Active})
	s.servePacketConn(ctx, pc4)
	return nil
}

func (s *LocalServer) serveTCPListener(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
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
		select {
		case s.tcpSem <- struct{}{}:
			go func(c net.Conn) {
				stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer func() {
					stopClose()
					_ = c.Close()
					if r := recover(); r != nil {
						log.Printf("[dns] panic in TCP DNS worker: %v", r)
					}
					<-s.tcpSem
				}()
				s.serveTCPConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *LocalServer) serveTCPConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qLen < 12 || qLen > 4096 {
		return
	}
	query := make([]byte, qLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	resp, ok := s.resolveWireQuery(ctx, query)
	if !ok || len(resp) < 12 || len(resp) > 65535 {
		return
	}
	var out [2]byte
	binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
	_, _ = conn.Write(out[:])
	_, _ = conn.Write(resp)
}

func (s *LocalServer) servePacketConn(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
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
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		maxUDPPayload := parseEDNS0PayloadSize(pkt)

		// Fast path: serve cache hits inline without spawning a goroutine (<0.05ms!),
		// bypassing cache for TCPBoost hosts so runtime readiness toggles apply instantly.
		if qname, qtype, ok := parseQuestion(pkt); ok {
			if _, boosted := s.matchTCPBoost(qname); !boosted {
				if cached, hit := s.getCached(qname, qtype, pkt[0], pkt[1]); hit {
					if len(cached) > maxUDPPayload {
						if trunc := buildTruncatedReply(cached, pkt); trunc != nil {
							cached = trunc
						}
					}
					_, _ = pc.WriteTo(cached, addr)
					continue
				}
			}
		}

		// Bounded concurrency for network upstream lookups
		select {
		case s.udpSem <- struct{}{}:
			go func(p []byte, a net.Addr, maxLen int) {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("[dns] panic in UDP DNS worker: %v", r)
					}
					<-s.udpSem
				}()
				s.handleQueryWithMaxSize(ctx, pc, a, p, maxLen)
			}(pkt, addr, maxUDPPayload)
		default:
			// Drop excess burst packet cleanly instead of exhausting memory/goroutines
		}
	}
}

func (s *LocalServer) setServerCtx(ctx context.Context) {
	s.serverCtxMu.Lock()
	s.serverCtx = ctx
	s.serverCtxMu.Unlock()
}

func (s *LocalServer) clearServerCtx() {
	s.serverCtxMu.Lock()
	s.serverCtx = nil
	s.serverCtxMu.Unlock()
}

func (s *LocalServer) activeServerCtx() context.Context {
	s.serverCtxMu.RLock()
	ctx := s.serverCtx
	s.serverCtxMu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func clampReplyTTL(msg []byte, maxTTLSec uint32) {
	if len(msg) < 12 {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))
	pos := 12
	var err error
	for i := 0; i < qdCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+4 > len(msg) {
			return
		}
		pos += 4
	}
	totalRR := anCount + nsCount + arCount
	for i := 0; i < totalRR; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+10 > len(msg) {
			return
		}
		rrType := binary.BigEndian.Uint16(msg[pos : pos+2])
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		if pos+10+rdLen > len(msg) {
			return
		}
		// Never mutate EDNS0 OPT pseudo-RR (type 41): its TTL field encodes extended RCODE + flags.
		if rrType != 41 {
			if cur := binary.BigEndian.Uint32(msg[pos+4 : pos+8]); cur > maxTTLSec {
				binary.BigEndian.PutUint32(msg[pos+4:pos+8], maxTTLSec)
			}
		}
		pos += 10 + rdLen
	}
}

func (s *LocalServer) getCached(qname string, qtype uint16, txID0, txID1 byte) ([]byte, bool) {
	resp, state, _ := s.getCachedSWR(qname, qtype, txID0, txID1)
	if state != cacheHitFresh {
		return nil, false
	}
	return resp, true
}

func (s *LocalServer) getCachedSWR(qname string, qtype uint16, txID0, txID1 byte) ([]byte, cacheLookupState, bool) {
	key := dnsCacheKey{qname: qname, qtype: qtype}
	now := time.Now()
	s.cacheMu.RLock()
	ent, ok := s.cache[key]
	s.cacheMu.RUnlock()
	if !ok || len(ent.wire) < 12 {
		return nil, cacheMiss, false
	}
	if !now.After(ent.expiresAt) {
		out := make([]byte, len(ent.wire))
		copy(out, ent.wire)
		out[0], out[1] = txID0, txID1
		return out, cacheHitFresh, false
	}
	if !ent.staleUntil.IsZero() && now.Before(ent.staleUntil) {
		out := make([]byte, len(ent.wire))
		copy(out, ent.wire)
		clampReplyTTL(out, dnsStaleReplyTTL)
		out[0], out[1] = txID0, txID1
		return out, cacheHitStale, !now.Before(ent.nextSWRAt)
	}
	return nil, cacheMiss, false
}

func (s *LocalServer) putCached(qname string, qtype uint16, resp []byte, isAI bool) {
	s.putCachedTTLIfGen(qname, qtype, resp, isAI, 0, 0)
}

func (s *LocalServer) putCachedTTL(qname string, qtype uint16, resp []byte, isAI bool, maxTTLSec uint32) {
	s.putCachedTTLIfGen(qname, qtype, resp, isAI, maxTTLSec, 0)
}

func (s *LocalServer) putCachedTTLIfGen(qname string, qtype uint16, resp []byte, isAI bool, maxTTLSec uint32, expectedGen uint64) {
	if len(resp) < 12 {
		return
	}
	// Never cache truncated (TC=1) replies.
	if resp[2]&0x02 != 0 {
		return
	}
	// Only cache NOERROR (rcode 0) or NXDOMAIN (rcode 3) responses
	rcode := resp[3] & 0x0F
	if rcode != 0 && rcode != 3 {
		return
	}
	ttlSec := extractMinTTL(resp)
	if rcode == 3 {
		ttlSec = 30
	}
	if ttlSec < 30 {
		ttlSec = 30
	}
	if ttlSec > 300 {
		ttlSec = 300
	}
	if maxTTLSec > 0 && ttlSec > maxTTLSec {
		ttlSec = maxTTLSec
	}
	wire := make([]byte, len(resp))
	copy(wire, resp)
	wire[0], wire[1] = 0, 0

	key := dnsCacheKey{qname: qname, qtype: qtype}
	now := time.Now()
	expiresAt := now.Add(time.Duration(ttlSec) * time.Second)
	var staleUntil time.Time
	if !isAI && rcode == 0 && (maxTTLSec == 0 || maxTTLSec >= 30) {
		staleUntil = expiresAt.Add(dnsStaleGrace)
	}
	s.cacheMu.Lock()
	if expectedGen != 0 && s.cacheGen.Load() != expectedGen {
		s.cacheMu.Unlock()
		return
	}
	if prev, exists := s.cache[key]; exists {
		s.cacheBytes -= len(prev.wire)
		if s.cacheBytes < 0 {
			s.cacheBytes = 0
		}
		delete(s.cache, key)
	}
	if len(s.cache) >= maxDNSCacheEntries || s.cacheBytes+len(wire) > maxDNSCacheBytes {
		for k, v := range s.cache {
			trulyExpired := (!v.staleUntil.IsZero() && now.After(v.staleUntil)) || (v.staleUntil.IsZero() && now.After(v.expiresAt))
			if trulyExpired {
				s.cacheBytes -= len(v.wire)
				delete(s.cache, k)
			}
		}
		if s.cacheBytes < 0 {
			s.cacheBytes = 0
		}
	}
	if len(s.cache) >= maxDNSCacheEntries || s.cacheBytes+len(wire) > maxDNSCacheBytes {
		for k, v := range s.cache {
			if now.After(v.expiresAt) {
				s.cacheBytes -= len(v.wire)
				delete(s.cache, k)
			}
		}
		if s.cacheBytes < 0 {
			s.cacheBytes = 0
		}
	}
	if len(s.cache) >= maxDNSCacheEntries || s.cacheBytes+len(wire) > maxDNSCacheBytes {
		type cacheItem struct {
			key       dnsCacheKey
			expiresAt time.Time
			size      int
		}
		items := make([]cacheItem, 0, len(s.cache))
		for k, v := range s.cache {
			items = append(items, cacheItem{key: k, expiresAt: v.expiresAt, size: len(v.wire)})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].expiresAt.Before(items[j].expiresAt)
		})
		for _, it := range items {
			if len(s.cache) < maxDNSCacheEntries && s.cacheBytes+len(wire) <= maxDNSCacheBytes {
				break
			}
			delete(s.cache, it.key)
			s.cacheBytes -= it.size
		}
		if s.cacheBytes < 0 {
			s.cacheBytes = 0
		}
	}
	if len(wire) <= maxDNSCacheBytes {
		s.cache[key] = dnsCacheEntry{
			wire:       wire,
			expiresAt:  expiresAt,
			staleUntil: staleUntil,
			isAI:       isAI,
		}
		s.cacheBytes += len(wire)
	}
	s.cacheMu.Unlock()
}

func (s *LocalServer) triggerSWRRefresh(qname string, qtype uint16, query []byte) {
	if s == nil || s.swrSem == nil {
		return
	}
	key := dnsCacheKey{qname: qname, qtype: qtype}
	gen := s.cacheGen.Load()
	s.swrMu.Lock()
	if s.swrInFlight == nil {
		s.swrInFlight = make(map[dnsCacheKey]struct{})
	}
	if _, busy := s.swrInFlight[key]; busy {
		s.swrMu.Unlock()
		return
	}
	s.swrInFlight[key] = struct{}{}
	s.swrMu.Unlock()

	select {
	case s.swrSem <- struct{}{}:
	default:
		s.swrMu.Lock()
		delete(s.swrInFlight, key)
		s.swrMu.Unlock()
		return
	}

	qCopy := append([]byte(nil), query...)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[dns] panic in SWR DNS refresh: %v", r)
			}
			<-s.swrSem
			s.swrMu.Lock()
			delete(s.swrInFlight, key)
			s.swrMu.Unlock()
		}()
		baseCtx := s.activeServerCtx()
		if baseCtx.Err() != nil {
			return
		}
		rCtx, cancel := context.WithTimeout(baseCtx, 4*time.Second)
		defer cancel()
		if _, ok := s.resolveWireQueryUncached(rCtx, qCopy, gen); !ok {
			s.cacheMu.Lock()
			if s.cacheGen.Load() == gen {
				if ent, exists := s.cache[key]; exists {
					ent.nextSWRAt = time.Now().Add(5 * time.Second)
					s.cache[key] = ent
				}
			}
			s.cacheMu.Unlock()
		}
	}()
}

// FlushCache clears all in-memory DNS and clean Twitch CDN caches and triggers OnCacheFlushed.
func (s *LocalServer) FlushCache() {
	if s == nil {
		return
	}
	s.flushAllCache()
}

func (s *LocalServer) notifyCacheFlushed() {
	if s == nil || s.OnCacheFlushed == nil {
		return
	}
	if !s.flushNotifyPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.flushNotifyPending.Store(false)
		s.OnCacheFlushed()
	}()
}

func (s *LocalServer) flushAllCache() {
	s.cacheMu.Lock()
	s.cacheGen.Add(1)
	clear(s.cache)
	s.cacheBytes = 0
	s.cacheMu.Unlock()
	s.twitchCleanMu.Lock()
	clear(s.twitchCleanCache)
	s.twitchCleanMu.Unlock()
	s.notifyCacheFlushed()
}

func (s *LocalServer) rememberTwitchCleanIPs(qname string, ips []net.IP) {
	if s == nil {
		return
	}
	filtered := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip != nil && !isSinkholedOrInvalidPublicIP(ip) {
			filtered = append(filtered, ip)
		}
	}
	clean := filterCleanTwitchCloudFrontIPs(filtered)
	if len(clean) == 0 {
		return
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if host == "" {
		return
	}
	now := time.Now()
	s.twitchCleanMu.Lock()
	if s.twitchCleanCache == nil {
		s.twitchCleanCache = make(map[string]twitchCleanEntry)
	}
	if len(s.twitchCleanCache) >= twitchCleanCacheMaxSize {
		for k, ent := range s.twitchCleanCache {
			if !now.Before(ent.expiresAt) {
				delete(s.twitchCleanCache, k)
			}
		}
		if len(s.twitchCleanCache) >= twitchCleanCacheMaxSize {
			for k := range s.twitchCleanCache {
				delete(s.twitchCleanCache, k)
				if len(s.twitchCleanCache) <= twitchCleanCacheMaxSize/2 {
					break
				}
			}
		}
	}
	s.twitchCleanCache[host] = twitchCleanEntry{
		ips:       clean,
		expiresAt: now.Add(twitchCleanCacheTTL),
	}
	s.twitchCleanMu.Unlock()
}

func (s *LocalServer) getTwitchCleanIPs(qname string) []net.IP {
	if s == nil {
		return nil
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if host == "" {
		return nil
	}
	now := time.Now()
	s.twitchCleanMu.RLock()
	ent, ok := s.twitchCleanCache[host]
	s.twitchCleanMu.RUnlock()
	if !ok || !now.Before(ent.expiresAt) || len(ent.ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ent.ips))
	for i, ip := range ent.ips {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out[i] = cp
	}
	return out
}

func (s *LocalServer) flushAICache() {
	s.cacheMu.Lock()
	s.cacheGen.Add(1)
	for k, v := range s.cache {
		if v.isAI || isAIDomain(k.qname) || isTwitchManifestDomain(k.qname) || isSpotifyUnlockDomain(k.qname) {
			s.cacheBytes -= len(v.wire)
			if s.cacheBytes < 0 {
				s.cacheBytes = 0
			}
			delete(s.cache, k)
		}
	}
	s.cacheMu.Unlock()
	s.notifyCacheFlushed()
}

func extractMinTTL(msg []byte) uint32 {
	if len(msg) < 12 {
		return 60
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return 60
	}
	pos := 12
	var err error
	for i := 0; i < qdCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+4 > len(msg) {
			return 60
		}
		pos += 4
	}
	var minTTL uint32 = 300
	found := false
	for i := 0; i < anCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+10 > len(msg) {
			break
		}
		ttl := binary.BigEndian.Uint32(msg[pos+4 : pos+8])
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10 + rdLen
		if pos > len(msg) {
			break
		}
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found {
		return 60
	}
	return minTTL
}

func (s *LocalServer) handleQueryWithMaxSize(ctx context.Context, pc net.PacketConn, clientAddr net.Addr, query []byte, maxUDPPayload int) {
	if resp, ok := s.resolveWireQuery(ctx, query); ok {
		if maxUDPPayload > 0 && len(resp) > maxUDPPayload {
			if trunc := buildTruncatedReply(resp, query); trunc != nil {
				resp = trunc
			}
		}
		_, _ = pc.WriteTo(resp, clientAddr)
	}
}

func (s *LocalServer) evaluateDoHResponse(qtype uint16, metaHost, twitchCDNHost bool, resp []byte, err error) dohEvalResult {
	if err != nil || len(resp) < 12 {
		return dohEvalResult{kind: dohEvalSkip}
	}
	rcode := resp[3] & 0x0F
	if rcode == 2 || rcode == 5 { // SERVFAIL or REFUSED -> try next upstream
		return dohEvalResult{kind: dohEvalErrStatus, resp: resp}
	}
	var decodedIPs []net.IP
	if qtype == TypeA && rcode == 0 {
		ips, _, derr := decodeDNSResponse(resp)
		if derr != nil {
			return dohEvalResult{kind: dohEvalSkip}
		}
		if len(ips) == 0 {
			return dohEvalResult{kind: dohEvalEmptyA, resp: resp}
		}
		if allSinkholedOrInvalidPublicIPs(ips) {
			// Do not cache or fall back to loopback/private DNS-rebinding answers.
			return dohEvalResult{kind: dohEvalSinkhole}
		}
		decodedIPs = ips
	}
	if metaHost {
		if qtype == TypeA {
			if allBlackholedMetaIPs(decodedIPs) {
				return dohEvalResult{kind: dohEvalMetaFallback, resp: resp}
			}
		} else if qtype == TypeHTTPS {
			if hintIPs, _, herr := decodeHTTPSResponse(resp); herr == nil && allBlackholedMetaIPs(hintIPs) {
				return dohEvalResult{kind: dohEvalMetaFallback, resp: resp}
			}
		}
	}
	if twitchCDNHost {
		if qtype == TypeA {
			if allThrottledTwitchCloudFrontIPs(decodedIPs) {
				return dohEvalResult{kind: dohEvalTwitchFallback, resp: resp}
			}
		} else if qtype == TypeHTTPS {
			if hintIPs, _, herr := decodeHTTPSResponse(resp); herr == nil && allThrottledTwitchCloudFrontIPs(hintIPs) {
				return dohEvalResult{kind: dohEvalTwitchFallback, resp: resp}
			}
		}
	}
	return dohEvalResult{kind: dohEvalAccept, resp: resp, decodedIPs: decodedIPs}
}

func (s *LocalServer) resolveWireQuery(ctx context.Context, query []byte) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	qname, qtype, ok := parseQuestion(query)
	if !ok {
		return nil, false
	}
	txID0, txID1 := query[0], query[1]

	// Fast-fail throttled/dead YouTube GGC cache clusters strictly matching rrN---sn-<cluster>.googlevideo.com
	// with NXDOMAIN purely in RAM (ZERO Windows hosts file edits!) so the YouTube player jumps to a healthy cluster.
	if s.isBlockedYTClusterHost(qname) {
		if nx := buildNXDOMAIN(query); nx != nil {
			return nx, true
		}
	}

	// Route allowlisted heavy TCP upload hosts (e.g. Discord GCS attachments) to Kordon's local
	// TLS-passthrough TCP Smart-Port relay without caching so runtime toggles take effect instantly.
	if boostIP, ok := s.matchTCPBoost(qname); ok {
		if qtype == TypeHTTPS || qtype == TypeAAAA {
			if empty := buildEmptyNOERROR(query); empty != nil {
				return empty, true
			}
		}
		if qtype == TypeA {
			if pinned := buildSingleAResponse(query, boostIP, 30); pinned != nil {
				return pinned, true
			}
		}
	}

	if cached, state, needRefresh := s.getCachedSWR(qname, qtype, txID0, txID1); state != cacheMiss {
		if state == cacheHitStale && needRefresh {
			s.triggerSWRRefresh(qname, qtype, query)
		}
		return cached, true
	}

	return s.resolveWireQueryUncached(ctx, query, 0)
}

func (s *LocalServer) resolveWireQueryUncached(ctx context.Context, query []byte, expectedGen uint64) ([]byte, bool) {
	if len(query) < 12 {
		return nil, false
	}
	qname, qtype, ok := parseQuestion(query)
	if !ok {
		return nil, false
	}
	txID0, txID1 := query[0], query[1]

	// Never leak local/LAN/private reverse DNS queries to Yandex DNS or external DoH.
	if isLocalOnly(qname) {
		if nx := buildNXDOMAIN(query); nx != nil {
			s.putCachedTTLIfGen(qname, qtype, nx, false, 30, expectedGen)
			return nx, true
		}
		return nil, false
	}

	// Keep Russian domains fast and CDN-local via Yandex DNS (77.88.8.8)
	if isRussianOrLocal(qname) {
		if resp, err := forwardRawUDP(ctx, query, s.ruUpstream, s.boundIfIdx()); err == nil {
			s.putCachedTTLIfGen(qname, qtype, resp, false, 0, expectedGen)
			return resp, true
		}
	}

	// Preserve client's DNS transaction ID while sending ID=0 over DoH (RFC 8484)
	dohQuery := append([]byte(nil), query...)
	dohQuery[0], dohQuery[1] = 0, 0

	// Geo-blocked AI services -> route via the verified live Smart-DoH SNI-proxy upstream,
	// pinning A-records strictly to s.aiStatus.ProxyIP (or s.geminiProxyIP for Gemini chat hosts when split-pinned)!
	if s.aiUnlock.Load() && isAIDomain(qname) {
		s.aiMu.RLock()
		activeURL := s.aiActiveURL
		pinnedIP := net.ParseIP(strings.TrimSpace(s.aiStatus.ProxyIP)).To4()
		geminiPinnedIP := net.ParseIP(strings.TrimSpace(s.geminiProxyIP)).To4()
		checked := s.aiStatus.Checked
		s.aiMu.RUnlock()

		// Dedicated clean /sorry/-free Gemini SNI-proxy pin (e.g. xbox-dns.ru 188.68.214.151)
		if geminiPinnedIP != nil && isGeminiChatDomain(qname) {
			if qtype == TypeHTTPS || qtype == TypeAAAA {
				if empty := buildEmptyNOERROR(query); empty != nil {
					return empty, true
				}
			}
			if qtype == TypeA {
				if pinnedResp := buildSingleAResponse(query, geminiPinnedIP, 120); pinnedResp != nil {
					s.putCachedTTLIfGen(qname, qtype, pinnedResp, true, 120, expectedGen)
					return pinnedResp, true
				}
			}
		}

		if activeURL != "" {
			if qtype == TypeHTTPS || qtype == TypeAAAA {
				if empty := buildEmptyNOERROR(query); empty != nil {
					return empty, true
				}
			}
			aiTimeout := 2500 * time.Millisecond
			if qtype == TypeA && checked && pinnedIP != nil {
				aiTimeout = 1100 * time.Millisecond
			}
			aiCtx, aiCancel := context.WithTimeout(ctx, aiTimeout)
			var resp []byte
			var err error
			if strings.HasPrefix(activeURL, "udp://") {
				resp, err = forwardRawUDP(aiCtx, query, strings.TrimPrefix(activeURL, "udp://"), s.boundIfIdx())
			} else if s.Resolver != nil {
				resp, err = s.Resolver.doDoHPost(aiCtx, activeURL, dohQuery)
			} else {
				err = errors.New("resolver nil")
			}
			aiCancel()

			if err == nil {
				if ips, ok := isValidSmartDoHReply(resp, qtype); ok {
					if qtype == TypeA {
						ip4 := ips[0].To4()
						// Never return or cache 0.0.0.0 from an AI DoH provider that does not support a domain
						if ip4 != nil && ip4.IsUnspecified() {
							goto aiFallbackDoH
						}
						if checked && pinnedIP != nil && ip4 != nil && !isDirectMajorCDNOrGoogleIP(ip4) && !ip4.Equal(pinnedIP) {
							if pinnedResp := buildSingleAResponse(query, pinnedIP, 120); pinnedResp != nil {
								s.putCachedTTLIfGen(qname, qtype, pinnedResp, true, 120, expectedGen)
								return pinnedResp, true
							}
						}
					}
					if !checked {
						s.putCachedTTLIfGen(qname, qtype, resp, true, 5, expectedGen)
					} else {
						s.putCachedTTLIfGen(qname, qtype, resp, true, 0, expectedGen)
					}
					resp[0], resp[1] = txID0, txID1
					return resp, true
				}
			}

			// Keep serving the verified pinned IP briefly if the Smart-DoH endpoint had a transient hiccup
			if qtype == TypeA && checked && pinnedIP != nil {
				nowUnix := time.Now().Unix()
				if last := s.aiPinLogAt.Load(); nowUnix-last >= 120 && s.aiPinLogAt.CompareAndSwap(last, nowUnix) {
					log.Printf("[dns] AI Smart-DoH (%s) не ответил вовремя — откат на проверенный IP %s", qname, pinnedIP)
				}
				if pinnedResp := buildSingleAResponse(query, pinnedIP, 60); pinnedResp != nil {
					s.putCachedTTLIfGen(qname, qtype, pinnedResp, true, 60, expectedGen)
					return pinnedResp, true
				}
			}
		}
	}
aiFallbackDoH:

	// Twitch 1080p/1440p (2K) manifest unlock -> route ONLY usher.ttvnw.net & gql.twitch.tv via Smart-DoH SNI proxy!
	// Actual video chunks (video-weaver/video-edge) stay 100% direct through the user's ISP!
	if s.twitchUnlock.Load() && isTwitchManifestDomain(qname) {
		s.twitchMu.RLock()
		activeURL := s.twitchActiveURL
		twChecked := s.twitchStatus.Checked
		twPinnedIP := net.ParseIP(strings.TrimSpace(s.twitchStatus.ProxyIP)).To4()
		s.twitchMu.RUnlock()
		if activeURL != "" {
			// Suppress Type 65 HTTPS/SVCB and AAAA so Chrome never bypasses our SNI proxy via ipv4hint/HTTP3/IPv6!
			if qtype == TypeHTTPS || qtype == TypeAAAA {
				if empty := buildEmptyNOERROR(query); empty != nil {
					return empty, true
				}
			}
			// Fast-path: serve the already-verified live SNI-proxy IP straight from RAM (<0.05 ms)
			// instead of waiting 300-600 ms (or 2.5 s timeout) for a DoH lookup to xbox-dns.ru on every TTL expiry!
			if qtype == TypeA && twChecked && twPinnedIP != nil {
				if pinnedResp := buildSingleAResponse(query, twPinnedIP, 120); pinnedResp != nil {
					s.putCachedTTLIfGen(qname, qtype, pinnedResp, true, 120, expectedGen)
					return pinnedResp, true
				}
			}
			twCtx, twCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			if strings.HasPrefix(activeURL, "udp://") {
				if resp, err := forwardRawUDP(twCtx, query, strings.TrimPrefix(activeURL, "udp://"), s.boundIfIdx()); err == nil {
					if ips, ok := isValidSmartDoHReply(resp, qtype); ok && (qtype != TypeA || !allUnspecifiedIPs(ips)) {
						twCancel()
						if !twChecked {
							s.putCachedTTLIfGen(qname, qtype, resp, true, 5, expectedGen)
						} else {
							s.putCachedTTLIfGen(qname, qtype, resp, true, 0, expectedGen)
						}
						return resp, true
					}
				}
			} else if s.Resolver != nil {
				if resp, err := s.Resolver.doDoHPost(twCtx, activeURL, dohQuery); err == nil {
					if ips, ok := isValidSmartDoHReply(resp, qtype); ok && (qtype != TypeA || !allUnspecifiedIPs(ips)) {
						twCancel()
						if !twChecked {
							s.putCachedTTLIfGen(qname, qtype, resp, true, 5, expectedGen)
						} else {
							s.putCachedTTLIfGen(qname, qtype, resp, true, 0, expectedGen)
						}
						resp[0], resp[1] = txID0, txID1
						return resp, true
					}
				}
			}
			twCancel()
			for _, udpAddr := range twitchUDPFallbacks {
				twUDPCtx, twUDPCancel := context.WithTimeout(ctx, 2*time.Second)
				resp, err := forwardRawUDP(twUDPCtx, query, udpAddr, s.boundIfIdx())
				twUDPCancel()
				if err == nil {
					if ips, ok := isValidSmartDoHReply(resp, qtype); ok && (qtype != TypeA || !allUnspecifiedIPs(ips)) {
						s.putCachedTTLIfGen(qname, qtype, resp, true, 0, expectedGen)
						return resp, true
					}
				}
			}
		}
	}

	// Spotify Desktop & Web HTTPS/WSS login & API unlock -> route ONLY control/login/API hosts via Smart-DoH SNI proxy!
	// Binary Access Points (ap-*.spotify.com:4070), apresolve.spotify.com, audio, and album covers stay 100% direct.
	if s.spotifyUnlock.Load() && isSpotifyUnlockDomain(qname) {
		s.spotifyMu.RLock()
		activeURL := s.spotifyActiveURL
		spChecked := s.spotifyStatus.Checked
		spPinnedIP := net.ParseIP(strings.TrimSpace(s.spotifyStatus.ProxyIP)).To4()
		s.spotifyMu.RUnlock()
		if activeURL != "" {
			if qtype == TypeHTTPS || qtype == TypeAAAA {
				if empty := buildEmptyNOERROR(query); empty != nil {
					return empty, true
				}
			}
			if qtype == TypeA && spChecked && spPinnedIP != nil {
				if pinnedResp := buildSingleAResponse(query, spPinnedIP, 120); pinnedResp != nil {
					s.putCachedTTLIfGen(qname, qtype, pinnedResp, true, 120, expectedGen)
					return pinnedResp, true
				}
			}
			var resp []byte
			var err error
			if s.Resolver != nil {
				spCtx, spCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				resp, err = s.Resolver.doDoHPost(spCtx, activeURL, dohQuery)
				spCancel()
			} else {
				err = errors.New("resolver nil")
			}
			if err == nil {
				if ips, ok := isValidSmartDoHReply(resp, qtype); ok && (qtype != TypeA || (!allUnspecifiedIPs(ips) && !isDirectSpotifyOrFastlyIP(ips[0].To4()))) {
					if !spChecked {
						s.putCachedTTLIfGen(qname, qtype, resp, true, 5, expectedGen)
					} else {
						s.putCachedTTLIfGen(qname, qtype, resp, true, 0, expectedGen)
					}
					resp[0], resp[1] = txID0, txID1
					return resp, true
				}
			}
		}
	}

	// Telegram Mini-Apps/Web rescue: when default telegram.org IP (e.g. 149.154.167.99) is TCP-SYN blackholed,
	// steer only the 5 verified official Telegram web hosts to the probed live official edge (e.g. 149.154.167.220).
	if isTelegramWebDomain(qname) {
		s.tgWebMu.RLock()
		fbIPStr := s.tgWebFallbackIP
		s.tgWebMu.RUnlock()
		if fbIP := net.ParseIP(strings.TrimSpace(fbIPStr)).To4(); fbIP != nil {
			if qtype == TypeHTTPS || qtype == TypeAAAA {
				if empty := buildEmptyNOERROR(query); empty != nil {
					s.putCachedTTLIfGen(qname, qtype, empty, false, 120, expectedGen)
					return empty, true
				}
			}
			if qtype == TypeA {
				if pinnedResp := buildSingleAResponse(query, fbIP, 120); pinnedResp != nil {
					s.putCachedTTLIfGen(qname, qtype, pinnedResp, false, 120, expectedGen)
					return pinnedResp, true
				}
			}
		}
	}

	// Foreign IPv6-Guard: if startup probe confirmed ISP's foreign IPv6 is broken/blocked while IPv4 works,
	// return clean NODATA for foreign AAAA so browsers skip 3-second Happy Eyeballs stalls (.ru keeps IPv6!).
	if qtype == TypeAAAA && s.antiDropECH.Load() && s.ipv6SuppressForeign.Load() && !isRussianOrLocal(qname) {
		if empty := buildEmptyNOERROR(query); empty != nil {
			return empty, true
		}
	}

	// Roblox thumbnails (tr.rbxcdn.com / trns1.rbxcdn.com): Quad9/ControlD resolve tr.rbxcdn.com to
	// AWS CloudFront (traws.rbxcdn.com -> 13.249.8.x), which Rostelecom throttles to ~0.26 Mbps (~21s for
	// 20 thumbnails, causing 38x 60s timeouts). Roblox's official Akamai alias trak.rbxcdn.com serves the
	// exact same URLs and *.rbxcdn.com TLS cert at ~2.8 Mbps (11x faster).
	if isRobloxThumbnailAlias(qname) {
		if qtype == TypeHTTPS {
			if empty := buildEmptyNOERROR(query); empty != nil {
				s.putCachedTTLIfGen(qname, qtype, empty, false, 120, expectedGen)
				return empty, true
			}
		}
		if qtype == TypeA && s.Resolver != nil {
			akCtx, akCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			akRes, akErr := s.Resolver.resolveDoHAOnly(akCtx, robloxThumbnailAkamaiHost, s.Resolver.upstreamsForHost(robloxThumbnailAkamaiHost))
			akCancel()
			if akErr == nil && akRes != nil && len(akRes.IPs) > 0 {
				if synthResp := buildAResponse(query, akRes.IPs, 120); synthResp != nil {
					s.putCachedTTLIfGen(qname, qtype, synthResp, false, 120, expectedGen)
					return synthResp, true
				}
			}
		}
	}

	// Independent per-upstream timeout (1.8s each) with hedged DoH (80ms delay on top 2 upstreams)
	// so a slow primary fails over fast with zero extra traffic when the primary is snappy.
	// Meta domains try ControlD p0 -> Cloudflare -> Quad9 first and skip RKN-blackholed 31.13.x / 157.240.205.x POPs;
	// Roblox CDN domains try Quad9 -> ControlD p0 first, and ANY TypeA NOERROR reply with 0 A records (e.g.
	// tr.rbxcdn.com -> trns1.rbxcdn.com NODATA under RU ECS) fails over to the next upstream instead of caching empty!
	isSpecial := isAIDomain(qname) || isTwitchManifestDomain(qname) || isSpotifyUnlockDomain(qname)
	metaHost := isMetaDomain(qname)
	twitchCDNHost := isTwitchVideoCDNDomain(qname)
	var metaFallbackResp []byte
	var twitchFallbackResp []byte
	var emptyAFallbackResp []byte
	var errStatusFallbackResp []byte
	rejectedSinkhole := false
	var upstreams []dohUpstream
	if s.Resolver != nil {
		upstreams = s.Resolver.upstreamsForHost(qname)
	}

	recordEval := func(ev dohEvalResult) {
		switch ev.kind {
		case dohEvalErrStatus:
			if errStatusFallbackResp == nil {
				errStatusFallbackResp = ev.resp
			}
		case dohEvalEmptyA:
			if emptyAFallbackResp == nil {
				emptyAFallbackResp = ev.resp
			}
		case dohEvalSinkhole:
			rejectedSinkhole = true
		case dohEvalMetaFallback:
			if metaFallbackResp == nil {
				metaFallbackResp = ev.resp
			}
		case dohEvalTwitchFallback:
			if twitchFallbackResp == nil {
				twitchFallbackResp = ev.resp
			}
		}
	}
	finalizeAccepted := func(ev dohEvalResult) ([]byte, bool) {
		resp := ev.resp
		if twitchCDNHost && qtype == TypeA {
			s.rememberTwitchCleanIPs(qname, ev.decodedIPs)
		}
		// RFC 9460 sanitization: strip ECH (blocks cloudflare-ech.com) and strip h3 ALPN for QUIC-drop domains
		// (stripH3 stays active even if antiDropECH is disabled).
		if qtype == TypeHTTPS {
			stripECH := s.antiDropECH.Load()
			stripH3 := s.isQUICDropDomain(qname)
			if stripECH || stripH3 {
				if sanitized, changed := SanitizeHTTPSResponse(resp, stripECH, stripH3); changed {
					resp = sanitized
				}
			}
		}
		tgWebUnchecked := false
		if isTelegramWebDomain(qname) {
			s.tgWebMu.RLock()
			tgWebUnchecked = !s.tgWebChecked
			s.tgWebMu.RUnlock()
		}
		// If an AI or Twitch manifest domain briefly fell back to regular DoH (e.g. SNI-proxy hiccup),
		// tag it isAI=true and cap TTL to 15s so a direct RU IP never sticks for 5 minutes!
		if isSpecial {
			s.putCachedTTLIfGen(qname, qtype, resp, true, 15, expectedGen)
		} else if tgWebUnchecked {
			s.putCachedTTLIfGen(qname, qtype, resp, false, 15, expectedGen)
		} else {
			s.putCachedTTLIfGen(qname, qtype, resp, false, 0, expectedGen)
		}
		resp[0], resp[1] = txID0, txID1
		return resp, true
	}

	startIdx := 0
	hedgeDelay := s.effectiveHedgeDelay()
	if len(upstreams) >= 2 && hedgeDelay > 0 && ctx.Err() == nil {
		hedgeCtx, hedgeCancel := context.WithCancel(ctx)
		ch := make(chan dohEvalResult, 2)
		launchUpstream := func(up dohUpstream) {
			go func(u dohUpstream) {
				upCtx, upCancel := context.WithTimeout(hedgeCtx, 1800*time.Millisecond)
				resp, err := s.Resolver.doDoHPost(upCtx, u.url, dohQuery)
				upCancel()
				ch <- s.evaluateDoHResponse(qtype, metaHost, twitchCDNHost, resp, err)
			}(up)
		}
		launchUpstream(upstreams[0])
		timer := time.NewTimer(hedgeDelay)
		select {
		case ev := <-ch:
			timer.Stop()
			hedgeCancel()
			if ev.kind == dohEvalAccept {
				return finalizeAccepted(ev)
			}
			recordEval(ev)
			startIdx = 1
		case <-ctx.Done():
			timer.Stop()
			hedgeCancel()
			startIdx = len(upstreams)
		case <-timer.C:
			launchUpstream(upstreams[1])
			for remaining := 2; remaining > 0; remaining-- {
				select {
				case ev := <-ch:
					if ev.kind == dohEvalAccept {
						hedgeCancel()
						return finalizeAccepted(ev)
					}
					recordEval(ev)
				case <-ctx.Done():
					remaining = 0
					startIdx = len(upstreams)
				}
			}
			hedgeCancel()
			if startIdx == 0 {
				startIdx = 2
			}
		}
	}

	for i := startIdx; i < len(upstreams); i++ {
		if ctx.Err() != nil {
			break
		}
		upCtx, upCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		resp, err := s.Resolver.doDoHPost(upCtx, upstreams[i].url, dohQuery)
		upCancel()
		ev := s.evaluateDoHResponse(qtype, metaHost, twitchCDNHost, resp, err)
		if ev.kind == dohEvalAccept {
			return finalizeAccepted(ev)
		}
		recordEval(ev)
	}
	if metaFallbackResp != nil {
		resp := metaFallbackResp
		if qtype == TypeHTTPS {
			stripECH := s.antiDropECH.Load()
			stripH3 := s.isQUICDropDomain(qname)
			if stripECH || stripH3 {
				if sanitized, changed := SanitizeHTTPSResponse(resp, stripECH, stripH3); changed {
					resp = sanitized
				}
			}
		}
		s.putCachedTTLIfGen(qname, qtype, resp, false, 30, expectedGen)
		resp[0], resp[1] = txID0, txID1
		return resp, true
	}
	if twitchFallbackResp != nil {
		if cleanIPs := s.getTwitchCleanIPs(qname); len(cleanIPs) > 0 {
			if qtype == TypeA {
				nowUnix := time.Now().Unix()
				if last := s.twitchCleanLogAt.Load(); nowUnix-last >= 300 && s.twitchCleanLogAt.CompareAndSwap(last, nowUnix) {
					log.Printf("[dns] Twitch CDN (%s): все апстримы отдали зашейпленный блок — удержан чистый IP %s из кеша", qname, cleanIPs[0])
				}
				if synthResp := buildAResponse(query, cleanIPs, twitchCleanReplyTTL); synthResp != nil {
					s.putCachedTTLIfGen(qname, qtype, synthResp, false, twitchCleanReplyTTL, expectedGen)
					return synthResp, true
				}
			} else if qtype == TypeHTTPS {
				if empty := buildEmptyNOERROR(query); empty != nil {
					s.putCachedTTLIfGen(qname, qtype, empty, false, twitchCleanReplyTTL, expectedGen)
					return empty, true
				}
			}
		}
		resp := twitchFallbackResp
		if qtype == TypeHTTPS {
			stripECH := s.antiDropECH.Load()
			stripH3 := s.isQUICDropDomain(qname)
			if stripECH || stripH3 {
				if sanitized, changed := SanitizeHTTPSResponse(resp, stripECH, stripH3); changed {
					resp = sanitized
				}
			}
		}
		// Short 15s TTL so we quickly retry for a clean CloudFront subnet on the next minute.
		s.putCachedTTLIfGen(qname, qtype, resp, false, 15, expectedGen)
		resp[0], resp[1] = txID0, txID1
		return resp, true
	}
	// Last-resort Roblox thumbnail CDN resilience: if EVERY upstream returned 0 A records for tr.rbxcdn.com
	// (or its direct CNAME target trns1.rbxcdn.com) — e.g. Quad9/ControlD unreachable while Google/Cloudflare
	// return RU-ECS trns1 NODATA — resolve its official AWS CloudFront alias traws.rbxcdn.com directly over DoH
	// (TypeA-only, never system DNS to avoid loopback recursion).
	if qtype == TypeA && isRobloxThumbnailAlias(qname) && s.Resolver != nil {
		fbCtx, fbCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		fbRes, fbErr := s.Resolver.resolveDoHAOnly(fbCtx, "traws.rbxcdn.com", s.Resolver.trawsFallbackUpstreams())
		fbCancel()
		if fbErr == nil && fbRes != nil && len(fbRes.IPs) > 0 {
			if synthResp := buildAResponse(query, fbRes.IPs, 120); synthResp != nil {
				s.putCachedTTLIfGen(qname, qtype, synthResp, false, 120, expectedGen)
				return synthResp, true
			}
		}
	}
	if emptyAFallbackResp != nil {
		resp := emptyAFallbackResp
		s.putCachedTTLIfGen(qname, qtype, resp, false, 15, expectedGen)
		resp[0], resp[1] = txID0, txID1
		return resp, true
	}
	if errStatusFallbackResp != nil {
		resp := errStatusFallbackResp
		resp[0], resp[1] = txID0, txID1
		return resp, true
	}

	if rejectedSinkhole {
		if sf := buildSERVFAIL(query); sf != nil {
			return sf, true
		}
		return nil, false
	}
	// Fallback to Yandex DNS if DoH temporarily unreachable (short 15s TTL so poisoned/fallback entries never stick).
	if resp, err := forwardRawUDP(ctx, query, s.ruUpstream, s.boundIfIdx()); err == nil {
		if qtype == TypeA && len(resp) >= 12 && (resp[3]&0x0F) == 0 {
			if ips, _, derr := decodeDNSResponse(resp); derr == nil && len(ips) > 0 && allSinkholedOrInvalidPublicIPs(ips) {
				if sf := buildSERVFAIL(query); sf != nil {
					return sf, true
				}
				return nil, false
			}
		}
		s.putCachedTTLIfGen(qname, qtype, resp, false, 15, expectedGen)
		return resp, true
	}
	return nil, false
}

func (s *LocalServer) boundIfIdx() uint32 {
	if s == nil || s.Resolver == nil {
		return 0
	}
	return s.Resolver.BoundIfIndex()
}

func forwardRawUDP(ctx context.Context, query []byte, upstream string, ifIdx uint32) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("short dns query")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	d := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: netif.ControlBindPublicDial(ifIdx),
	}
	c, err := d.DialContext(dctx, "udp4", upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if dl, ok := dctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, errors.New("short dns reply")
	}
	resp := buf[:n]
	if resp[0] != query[0] || resp[1] != query[1] {
		return nil, errors.New("dns transaction id mismatch")
	}
	if resp[2]&0x80 == 0 {
		return nil, errors.New("dns response missing QR bit")
	}
	return resp, nil
}

func parseQuestion(msg []byte) (string, uint16, bool) {
	if len(msg) < 12 {
		return "", 0, false
	}
	// Reject responses (QR!=0) and non-standard queries (OPCODE!=0).
	if msg[2]&0x80 != 0 || msg[2]&0x78 != 0 {
		return "", 0, false
	}
	qd := binary.BigEndian.Uint16(msg[4:6])
	if qd == 0 {
		return "", 0, false
	}
	pos := 12
	totalLen := 0
	var labels []string
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			pos++
			break
		}
		if l&0xC0 != 0 || l > 63 || pos+1+l > len(msg) {
			return "", 0, false
		}
		totalLen += l + 1
		if totalLen > 255 {
			return "", 0, false
		}
		lbl := msg[pos+1 : pos+1+l]
		for _, ch := range lbl {
			if ch == '.' {
				return "", 0, false
			}
		}
		labels = append(labels, string(lbl))
		pos += 1 + l
	}
	if pos+4 > len(msg) {
		return "", 0, false
	}
	qtype := binary.BigEndian.Uint16(msg[pos : pos+2])
	qclass := binary.BigEndian.Uint16(msg[pos+2 : pos+4])
	if qclass != classIN {
		return "", 0, false
	}
	return strings.ToLower(strings.Join(labels, ".")), qtype, true
}

func parseEDNS0PayloadSize(msg []byte) int {
	const defaultSize = 512
	if len(msg) < 12 {
		return defaultSize
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))
	if arCount == 0 {
		return defaultSize
	}
	pos := 12
	var err error
	for i := 0; i < qdCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+4 > len(msg) {
			return defaultSize
		}
		pos += 4
	}
	for i := 0; i < anCount+nsCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+10 > len(msg) {
			return defaultSize
		}
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10 + rdLen
		if pos > len(msg) {
			return defaultSize
		}
	}
	for i := 0; i < arCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil || pos+10 > len(msg) {
			return defaultSize
		}
		rrType := binary.BigEndian.Uint16(msg[pos : pos+2])
		rrClass := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10 + rdLen
		if pos > len(msg) {
			return defaultSize
		}
		if rrType == typeOPT {
			if rrClass < 512 {
				return 512
			}
			if rrClass > 4096 {
				return 4096
			}
			return rrClass
		}
	}
	return defaultSize
}

func buildTruncatedReply(resp, query []byte) []byte {
	base := query
	if len(resp) >= 12 {
		base = resp
	}
	if len(base) < 12 {
		return nil
	}
	qd := binary.BigEndian.Uint16(base[4:6])
	pos := 12
	var err error
	for i := uint16(0); i < qd; i++ {
		pos, err = skipDNSName(base, pos)
		if err != nil || pos+4 > len(base) {
			pos = 12
			qd = 0
			break
		}
		pos += 4
	}
	out := make([]byte, pos)
	copy(out, base[:pos])
	if len(query) >= 2 {
		out[0], out[1] = query[0], query[1]
	}
	out[2] = (out[2] | 0x82) // QR=1, TC=1
	out[3] = (out[3] & 0x0F) | 0x80
	binary.BigEndian.PutUint16(out[4:6], qd)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

func isLocalOnly(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || !strings.Contains(h, ".") {
		return true
	}
	for _, suf := range []string{".local", ".lan", ".internal", ".home.arpa"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	if strings.HasSuffix(h, ".in-addr.arpa") {
		if strings.HasSuffix(h, ".127.in-addr.arpa") ||
			strings.HasSuffix(h, ".10.in-addr.arpa") ||
			strings.HasSuffix(h, ".168.192.in-addr.arpa") ||
			strings.HasSuffix(h, ".254.169.in-addr.arpa") ||
			h == "127.in-addr.arpa" || h == "10.in-addr.arpa" {
			return true
		}
		for b := 16; b <= 31; b++ {
			suf := fmt.Sprintf(".%d.172.in-addr.arpa", b)
			if strings.HasSuffix(h, suf) {
				return true
			}
		}
	}
	if strings.HasSuffix(h, ".ip6.arpa") {
		if strings.HasSuffix(h, ".1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa") ||
			strings.HasSuffix(h, ".8.e.f.ip6.arpa") ||
			strings.HasSuffix(h, ".9.e.f.ip6.arpa") ||
			strings.HasSuffix(h, ".a.e.f.ip6.arpa") ||
			strings.HasSuffix(h, ".b.e.f.ip6.arpa") ||
			strings.HasSuffix(h, ".c.f.ip6.arpa") ||
			strings.HasSuffix(h, ".d.f.ip6.arpa") {
			return true
		}
	}
	return false
}

func isRussianOrLocal(host string) bool {
	if host == "" {
		return false
	}
	for _, suf := range []string{".ru", ".su", ".xn--p1ai"} {
		if strings.HasSuffix(host, suf) {
			return true
		}
	}
	for _, dom := range []string{"vk.com", "userapi.com", "vk-cdn.net", "yandex.com", "yandex.net", "yastatic.net"} {
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

// isAIDomain matches major geo-blocked AI platforms and their required API/backend subdomains
// (Google Gemini / AI Studio, Anthropic Claude, OpenAI ChatGPT, Grok, Copilot, Perplexity).
func isAIDomain(host string) bool {
	aiDomains := []string{
		// Google Gemini & AI Studio (full SPA + backend RPC endpoints)
		"gemini.google.com",
		"geminiweb-pa.clients6.google.com",
		"robinfrontend-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"proactivebackend-pa.clients6.google.com",
		"assistant-s3-pa.googleapis.com",
		"aistudio.google.com",
		"generativelanguage.googleapis.com",
		"alkalimakersuite-pa.clients6.google.com",
		"webchannel-alkalimakersuite-pa.clients6.google.com",
		"aisandbox-pa.googleapis.com",
		"aitestkitchen.withgoogle.com",
		"notebooklm.google.com",
		"notebook.google.com",
		"labs.google",
		"jules.google.com",
		"stitch.withgoogle.com",
		"flow.google.com",
		"usercontent.goog",
		// Anthropic Claude (chat, platform, Artifacts / Claude Design sandboxes)
		"claude.ai",
		"claude.com",
		"claude.site",
		"claudeusercontent.com",
		"anthropic.com",
		// OpenAI / ChatGPT / Sora
		"chatgpt.com",
		"openai.com",
		"oaistatic.com",
		"oaiusercontent.com",
		"sora.com",
		// Microsoft / GitHub Copilot, Grok, Perplexity, AI IDEs
		"copilot.microsoft.com",
		"githubcopilot.com",
		"grok.com",
		"x.ai",
		"perplexity.ai",
		"pplx.ai",
		"cursor.sh",
		"windsurf.com",
	}
	for _, dom := range aiDomains {
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

// isTwitchManifestDomain matches ONLY the two lightweight Twitch playlist/token endpoints
// (never video-weaver/video-edge CDN servers!) so 1080p60/1440p60 unlocks at zero video bandwidth cost.
func isTwitchManifestDomain(host string) bool {
	return host == "usher.ttvnw.net" || host == "gql.twitch.tv"
}

// isSpotifyUnlockDomain matches ONLY Spotify HTTPS/WSS 443 control, login, and API endpoints.
// It explicitly NEVER matches binary Access Points (ap-*.spotify.com:4070, ap.spotify.com,
// apresolve.spotify.com) or heavy image/audio CDNs (*.scdn.co, *.spotifycdn.com, heads-fa.spotify.com).
func isSpotifyUnlockDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch h {
	case "spotify.com",
		"www.spotify.com",
		"open.spotify.com",
		"accounts.spotify.com",
		"login5.spotify.com",
		"clienttoken.spotify.com",
		"api.spotify.com",
		"api-partner.spotify.com",
		"spclient.wg.spotify.com",
		"dealer.spotify.com",
		"exp.wg.spotify.com",
		"auth-callback.spotify.com",
		"challenge.spotify.com",
		"encore.spotify.com",
		"generic.wg.spotify.com",
		"link.tospotify.com":
		return true
	}
	return strings.HasSuffix(h, "-spclient.spotify.com") ||
		strings.HasSuffix(h, "-dealer.spotify.com") ||
		strings.HasSuffix(h, "-exp.spotify.com") ||
		strings.HasSuffix(h, ".accounts.spotify.com")
}

// isTelegramWebDomain matches ONLY the 24 empirically verified official Telegram web/API/OAuth
// and DC2/DC4 WebSocket/media shard hosts with valid TLS certificates on fallback edge 149.154.167.220
// (strictly excluding DC1/DC3/DC5 pluto/aurora/flora/kws1/kws5/cdn1/4 and www.telegram.org).
func isTelegramWebDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch h {
	case "telegram.org",
		"t.me",
		"web.telegram.org",
		"desktop.telegram.org",
		"core.telegram.org",
		"api.telegram.org",
		"oauth.telegram.org",
		"my.telegram.org",
		"telegram.me",
		"macos.telegram.org",
		"td.telegram.org",
		"telesco.pe",
		"venus.web.telegram.org",
		"venus-1.web.telegram.org",
		"vesta.web.telegram.org",
		"vesta-1.web.telegram.org",
		"kws2.web.telegram.org",
		"kws2-1.web.telegram.org",
		"kws4.web.telegram.org",
		"kws4-1.web.telegram.org",
		"zws2.web.telegram.org",
		"zws2-1.web.telegram.org",
		"zws4.web.telegram.org",
		"zws4-1.web.telegram.org":
		return true
	default:
		return false
	}
}

// isDirectMajorCDNOrGoogleIP detects direct Google / Cloudflare edge IPs (not SNI-proxy exit nodes).
func isDirectMajorCDNOrGoogleIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if isDirectGoogleIP(v4) {
		return true
	}
	return (v4[0] == 104 && v4[1] >= 16 && v4[1] <= 31) ||
		(v4[0] == 172 && v4[1] >= 64 && v4[1] <= 67) ||
		(v4[0] == 162 && v4[1] == 159) ||
		(v4[0] == 188 && v4[1] == 114)
}

// buildAResponse synthesizes a valid RFC 1035 A-record reply containing up to 8 valid IPv4 addresses.
func buildAResponse(query []byte, ips []net.IP, ttlSec uint32) []byte {
	if len(query) < 12 || len(ips) == 0 {
		return nil
	}
	v4s := make([]net.IP, 0, len(ips))
	var seen [8][4]byte
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsUnspecified() {
			continue
		}
		var key [4]byte
		copy(key[:], v4)
		dup := false
		for i := 0; i < len(v4s); i++ {
			if seen[i] == key {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		seen[len(v4s)] = key
		v4s = append(v4s, v4)
		if len(v4s) >= 8 {
			break
		}
	}
	if len(v4s) == 0 {
		return nil
	}
	qd := binary.BigEndian.Uint16(query[4:6])
	if qd == 0 {
		return nil
	}
	pos := 12
	var err error
	for i := uint16(0); i < qd; i++ {
		pos, err = skipDNSName(query, pos)
		if err != nil || pos+4 > len(query) {
			return nil
		}
		pos += 4
	}
	resp := make([]byte, pos+16*len(v4s))
	copy(resp, query[:pos])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(resp[4:6], qd)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(v4s)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	off := pos
	for _, v4 := range v4s {
		// Answer RR: pointer 0xC00C -> question name at offset 12
		resp[off] = 0xC0
		resp[off+1] = 0x0C
		binary.BigEndian.PutUint16(resp[off+2:off+4], TypeA)
		binary.BigEndian.PutUint16(resp[off+4:off+6], 1) // Class IN
		binary.BigEndian.PutUint32(resp[off+6:off+10], ttlSec)
		binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
		copy(resp[off+12:off+16], v4)
		off += 16
	}
	return resp
}

// buildSingleAResponse synthesizes a valid RFC 1035 single-A-record reply pointing at ip.
func buildSingleAResponse(query []byte, ip net.IP, ttlSec uint32) []byte {
	return buildAResponse(query, []net.IP{ip}, ttlSec)
}

// buildEmptyNOERROR constructs a valid RFC 1035 NODATA (NOERROR, 0 answers) response matching query's question
// so browsers cleanly skip HTTPS/SVCB ipv4hint or AAAA leaks and strictly use our proxied A record.
func buildEmptyNOERROR(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	qd := binary.BigEndian.Uint16(query[4:6])
	if qd == 0 {
		return nil
	}
	pos := 12
	var err error
	for i := uint16(0); i < qd; i++ {
		pos, err = skipDNSName(query, pos)
		if err != nil || pos+4 > len(query) {
			return nil
		}
		pos += 4
	}
	resp := make([]byte, pos)
	copy(resp, query[:pos])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
	binary.BigEndian.PutUint16(resp[4:6], qd)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func allSinkholedOrInvalidPublicIPs(ips []net.IP) bool {
	if len(ips) == 0 {
		return true
	}
	for _, ip := range ips {
		if !isSinkholedOrInvalidPublicIP(ip) {
			return false
		}
	}
	return true
}

func isValidSmartDoHReply(resp []byte, qtype uint16) ([]net.IP, bool) {
	if len(resp) < 12 || resp[3]&0x0F != 0 {
		return nil, false
	}
	if qtype == TypeA {
		ips, _, err := decodeDNSResponse(resp)
		if err != nil || len(ips) == 0 {
			return nil, false
		}
		for _, ip := range ips {
			if isSinkholedOrInvalidPublicIP(ip) {
				return nil, false
			}
		}
		return ips, true
	}
	return nil, true
}

// buildNXDOMAIN constructs a valid RFC 1035 NXDOMAIN (RCODE=3, 0 answers) response matching query's question.
func buildNXDOMAIN(query []byte) []byte {
	resp := buildEmptyNOERROR(query)
	if resp == nil {
		return nil
	}
	resp[3] = 0x83 // RA=1, RCODE=3 (NXDOMAIN)
	return resp
}

// buildSERVFAIL constructs a valid RFC 1035 SERVFAIL (RCODE=2, 0 answers) response matching query's question.
func buildSERVFAIL(query []byte) []byte {
	resp := buildEmptyNOERROR(query)
	if resp == nil {
		return nil
	}
	resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
	return resp
}
