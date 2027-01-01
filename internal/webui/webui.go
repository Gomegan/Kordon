package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"kordon/internal/anticheat"
	"kordon/internal/autostart"
	"kordon/internal/dns"
	"kordon/internal/l3engine"
	"kordon/internal/logbuf"
	"kordon/internal/nodriver"
	"kordon/internal/tcpboost"
	"kordon/internal/tgbridge"
	"kordon/internal/tgproxy"
	"kordon/internal/updater"
	"kordon/internal/winsys"
)

//go:embed ui/*
var embeddedUI embed.FS

// CoexistStatus describes active coordinated VPN coexistence (e.g. Ambi VPN v1 marker) for Web UI / API.
type CoexistStatus struct {
	Active        bool   `json:"active"`
	App           string `json:"app,omitempty"`
	Mode          string `json:"mode,omitempty"`
	ProxyPort     uint16 `json:"proxy_port,omitempty"`
	ExcludedIPs   int    `json:"excluded_ips,omitempty"`
	BoundNIC      string `json:"bound_nic,omitempty"`
	BoundIfIndex  uint32 `json:"bound_ifindex,omitempty"`
	IfIdxIsolated bool   `json:"ifidx_isolated,omitempty"`
	DNSPaused     bool   `json:"dns_paused,omitempty"`
}

const (
	sessionCookieName = "kordon_ui_session"
	tokenQueryParam   = "kordon_token"
	tokenHeaderName   = "X-Kordon-Token"
	maxJSONBodyBytes  = 64 << 10
)

// GenerateSessionToken returns a cryptographically random 256-bit hex token for Web UI session auth.
func GenerateSessionToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// AuthBootstrapURL constructs the one-time loopback bootstrap URL that exchanges the token for
// an HttpOnly SameSite=Strict cookie and redirects cleanly to "/".
func AuthBootstrapURL(listenAddr, token string) string {
	base := "http://" + strings.TrimSpace(listenAddr) + "/"
	if strings.TrimSpace(token) == "" {
		return base
	}
	q := url.Values{}
	q.Set(tokenQueryParam, token)
	return base + "?" + q.Encode()
}

// Server exposes Kordon's embedded Web UI and REST control API for the L3/L4 engine.
type Server struct {
	ListenAddr       string
	AuthToken        string
	DataDir          string
	LocalDNSOn       bool
	LocalDNSFunc     func() bool
	AIStatusFunc       func() dns.AIProviderStatus
	TwitchStatusFunc   func() dns.AIProviderStatus
	SpotifyStatusFunc  func() dns.AIProviderStatus
	IPv6GuardFunc      func() bool
	NoDriverStatusFunc func() nodriver.StatusSnapshot
	TCPBoostStatusFunc func() tcpboost.Status
	CoexistStatusFunc  func() CoexistStatus
	CheckAIFunc        func(context.Context) []dns.AIServiceCheck
	RefreshAIFunc      func(context.Context)
	Resolver           *dns.Resolver
	ISPStore           *l3engine.ISPProfileStore
	Manager            *l3engine.Manager
	Synthesizer        *l3engine.Synthesizer
	Guard              *anticheat.Guard
	TGBridge           *tgbridge.Bridge
	UpdateMonitor      *updater.Monitor
	Logs               *logbuf.Ring
	OnProfileSaved     func(l3engine.Profile)
	OnStart            func() error
	OnStop             func()
	OnAntiCheatSafe    func()
	OnOpenURL          func(string) error
	OnRestoreDNS          func() error
	OnFullUninstall       func() error
	OnStopConflicts       func() ([]string, error)
	OnStopVPNs            func() ([]string, error)
	OnUpdateRestart       func(exePath string)
	OnShutdown            func()
	NetThrottleStatusFunc func() l3engine.NetThrottleStatus
	OnSetNetThrottle      func(enabled bool) (l3engine.NetThrottleStatus, error)

	updateApplying atomic.Bool
	uninstalling   atomic.Bool
	healthBusy     atomic.Bool
	ytProbeBusy    atomic.Bool
	siteProbeBusy  atomic.Bool
	tgProbeBusy    atomic.Bool
	aiProbeBusy    atomic.Bool
	baseCtx        context.Context
}

// ListenWithFallback binds preferredAddr (strictly loopback, e.g. 127.0.0.1:10809), and if that
// port is already occupied by another local program (such as v2rayN on :10809), falls back to clean
// alternative loopback ports and finally an OS-assigned loopback port.
func ListenWithFallback(preferredAddr string) (net.Listener, string, error) {
	host := "127.0.0.1"
	trimmed := strings.TrimSpace(preferredAddr)
	if h, _, err := net.SplitHostPort(trimmed); err == nil && h != "" {
		host = h
	}
	if !isLoopbackHost(host) {
		return nil, "", fmt.Errorf("refusing to bind Web UI to non-loopback host %q", host)
	}
	candidates := []string{trimmed}
	for _, port := range []string{"10819", "10829", "10839", "18089", "0"} {
		cand := net.JoinHostPort(host, port)
		if cand != candidates[0] {
			candidates = append(candidates, cand)
		}
	}
	var lastErr error
	for _, addr := range candidates {
		if addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, ln.Addr().String(), nil
		}
		lastErr = err
	}
	return nil, "", fmt.Errorf("bind local Web UI listener: %w", lastErr)
}

// ListenAndServe runs the HTTP API and embedded UI until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if !isLoopbackHost(s.ListenAddr) {
		return fmt.Errorf("refusing to bind Web UI to non-loopback address %q", s.ListenAddr)
	}
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve serves the HTTP API and embedded UI on an already-bound listener until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	mux := http.NewServeMux()

	uiSub, err := fs.Sub(embeddedUI, "ui")
	if err != nil {
		_ = ln.Close()
		return err
	}
	mux.Handle("/", http.FileServer(http.FS(uiSub)))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/l3/start", s.handleStart)
	mux.HandleFunc("/api/l3/stop", s.handleStop)
	mux.HandleFunc("/api/l3/anticheat-safe", s.handleAntiCheatSafe)
	mux.HandleFunc("/api/l3/profile", s.handleProfile)
	mux.HandleFunc("/api/l3/health", s.handleHealth)
	mux.HandleFunc("/api/l3/synthesize", s.handleSynthesize)
	mux.HandleFunc("/api/telegram/proxies", s.handleTelegramProxies)
	mux.HandleFunc("/api/telegram/exclude", s.handleTelegramExclude)
	mux.HandleFunc("/api/tgbridge/config", s.handleTGBridgeConfig)
	mux.HandleFunc("/api/yt/probe", s.handleYTProbe)
	mux.HandleFunc("/api/yt/clusters", s.handleYTClusters)
	mux.HandleFunc("/api/site/diagnose", s.handleSiteDiagnose)
	mux.HandleFunc("/api/site/probe", s.handleSiteProbe)
	mux.HandleFunc("/api/site/action", s.handleSiteAction)
	mux.HandleFunc("/api/ecmp/reprobe", s.handleECMPReprobe)
	mux.HandleFunc("/api/export/router", s.handleRouterExport)
	mux.HandleFunc("/api/ai/check", s.handleAICheck)
	mux.HandleFunc("/api/ai/refresh", s.handleAIRefresh)
	mux.HandleFunc("/api/autostart", s.handleAutostart)
	mux.HandleFunc("/api/open-url", s.handleOpenURL)
	mux.HandleFunc("/api/conflicts/stop", s.handleStopConflicts)
	mux.HandleFunc("/api/vpns/stop", s.handleStopVPNs)
	mux.HandleFunc("/api/dns/restore", s.handleRestoreDNS)
	mux.HandleFunc("/api/system/net-throttle", s.handleNetThrottle)
	mux.HandleFunc("/api/system/uninstall", s.handleFullUninstall)
	mux.HandleFunc("/api/diagnostics/report", s.handleDiagnosticsReport)
	mux.HandleFunc("/api/update/check", s.handleUpdateCheck)
	mux.HandleFunc("/api/update/apply", s.handleUpdateApply)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)

	s.baseCtx = ctx
	srv := &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           securityMiddlewareWithToken(mux, s.AuthToken),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func extendWriteDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

func decodeJSONLimited(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	return dec.Decode(dst)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	health, healthAt := s.Synthesizer.LastHealth()
	var logLines []string
	if s.Logs != nil {
		logLines = s.Logs.Lines()
	}
	var aiSt dns.AIProviderStatus
	if s.AIStatusFunc != nil {
		aiSt = s.AIStatusFunc()
	}
	var twSt dns.AIProviderStatus
	if s.TwitchStatusFunc != nil {
		twSt = s.TwitchStatusFunc()
	}
	var spSt dns.AIProviderStatus
	if s.SpotifyStatusFunc != nil {
		spSt = s.SpotifyStatusFunc()
	}
	ispCount := 0
	if s.ISPStore != nil {
		ispCount = s.ISPStore.Count()
	}
	localDNSOn := s.LocalDNSOn
	if s.LocalDNSFunc != nil {
		localDNSOn = s.LocalDNSFunc()
	}
	ipv6Guard := false
	if s.IPv6GuardFunc != nil {
		ipv6Guard = s.IPv6GuardFunc()
	}
	var noDrv nodriver.StatusSnapshot
	if s.NoDriverStatusFunc != nil {
		noDrv = s.NoDriverStatusFunc()
	}
	var tcpBoostSt tcpboost.Status
	if s.TCPBoostStatusFunc != nil {
		tcpBoostSt = s.TCPBoostStatusFunc()
	}
	updateSnap := updater.StatusSnapshot{
		CurrentVersion: updater.CurrentVersion,
		Configured:     updater.IsConfigured(),
	}
	if s.UpdateMonitor != nil {
		updateSnap = s.UpdateMonitor.Status()
	}
	var tgBridgeSt tgbridge.Status
	if s.TGBridge != nil {
		tgBridgeSt = s.TGBridge.Status()
	}
	var netThrottleSt l3engine.NetThrottleStatus
	if s.NetThrottleStatusFunc != nil {
		netThrottleSt = s.NetThrottleStatusFunc()
	}
	var coexSt CoexistStatus
	if s.CoexistStatusFunc != nil {
		coexSt = s.CoexistStatusFunc()
	}
	var acSt anticheat.Status
	if s.Guard != nil {
		acSt = s.Guard.Status()
		if coexSt.Active {
			acSt.ActiveVPN = anticheat.FilterCoexistingVPNs(acSt.ActiveVPN, coexSt.App)
		}
	}
	synthStep, synthTotal := s.Synthesizer.ProgressStep()
	payload := map[string]any{
		"version":            updater.CurrentVersion,
		"update_configured":  updater.IsConfigured(),
		"update":             updateSnap,
		"engine":             s.Manager.Status(),
		"anticheat":          acSt,
		"coexistence":        coexSt,
		"nodriver":           noDrv,
		"tcp_boost":          tcpBoostSt,
		"tg_bridge":          tgBridgeSt,
		"net_throttle":       netThrottleSt,
		"local_dns_on":       localDNSOn,
		"ipv6_guard_active":  ipv6Guard,
		"ai_status":          aiSt,
		"twitch_status":      twSt,
		"spotify_status":     spSt,
		"network":            l3engine.DetectNetworkSignature(),
		"isp_profiles_count": ispCount,
		"autostart_on":       autostart.IsEnabled(),
		"catalog":            l3engine.Catalog,
		"synthesizing":       s.Synthesizer.IsSynthesizing(),
		"synth_progress":     s.Synthesizer.Progress(),
		"synth_step":         synthStep,
		"synth_total":        synthTotal,
		"last_report":        s.Synthesizer.LastReport(),
		"health":             health,
		"health_at":          healthAt,
		"logs":               logLines,
	}
	writeJSON(w, payload)
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var err error
	if s.OnStart != nil {
		err = s.OnStart()
	} else {
		err = s.Manager.Start()
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"status": "started"})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OnStop != nil {
		s.OnStop()
	} else {
		s.Manager.Stop()
	}
	writeJSON(w, map[string]string{"status": "stopped"})
}

func (s *Server) handleAntiCheatSafe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OnAntiCheatSafe != nil {
		s.OnAntiCheatSafe()
	} else {
		s.Manager.PauseForAntiCheat("Ручной безопасный режим")
	}
	writeJSON(w, map[string]string{"status": "unloaded"})
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var incoming l3engine.Profile
	if err := decodeJSONLimited(w, r, &incoming); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	updated, err := s.Manager.MutateProfile(func(cur *l3engine.Profile) error {
		// Preserve server-managed Telegram Bridge credentials and migration/synthesis metadata.
		incoming.TGBridgeDisabled = cur.TGBridgeDisabled
		incoming.TGBridgePort = cur.TGBridgePort
		incoming.TGBridgeSecret = cur.TGBridgeSecret
		incoming.TGBridgeWorker = cur.TGBridgeWorker
		incoming.TGBridgeLAN = cur.TGBridgeLAN
		incoming.DiscordBadsumMigrated = cur.DiscordBadsumMigrated
		incoming.GeneralAutoTTLMigrated = cur.GeneralAutoTTLMigrated
		incoming.SynthVersion = cur.SynthVersion
		incoming.LastSynthesized = cur.LastSynthesized
		*cur = incoming
		return nil
	})
	if err != nil {
		code := http.StatusBadRequest
		if strings.Contains(err.Error(), "winws2") || strings.Contains(err.Error(), "Access") || strings.Contains(err.Error(), "MoveFile") {
			code = http.StatusInternalServerError
		}
		w.WriteHeader(code)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if s.OnProfileSaved != nil {
		s.OnProfileSaved(updated)
	}
	writeJSON(w, map[string]string{"status": "updated"})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.healthBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "проверка уже выполняется"})
		return
	}
	defer s.healthBusy.Store(false)
	extendWriteDeadline(w, 2*time.Minute)
	res := s.Synthesizer.CheckHealth(r.Context())
	writeJSON(w, res)
}

func (s *Server) handleSynthesize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.Manager.Status().PausedAntiCheat {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "подбор недоступен во время паузы античита"})
		return
	}
	if s.Synthesizer.IsSynthesizing() {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "подбор стратегий уже выполняется"})
		return
	}
	baseCtx := s.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	go func() {
		_, _ = s.Synthesizer.Synthesize(baseCtx)
	}()
	writeJSON(w, map[string]string{"status": "started"})
}

func (s *Server) handleTelegramProxies(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.tgProbeBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "поиск прокси уже выполняется"})
		return
	}
	defer s.tgProbeBusy.Store(false)
	extendWriteDeadline(w, 90*time.Second)
	proxies, err := tgproxy.FindLiveProxies(r.Context(), 10)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, proxies)
}

func (s *Server) handleTelegramExclude(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Host string `json:"host"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	host := l3engine.NormalizeExcludeEntry(req.Host)
	if host == "" {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}
	changed := false
	updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
		for _, ex := range p.ExcludeDomains {
			if strings.EqualFold(strings.TrimSpace(ex), host) {
				return nil
			}
		}
		p.ExcludeDomains = append(p.ExcludeDomains, host)
		changed = true
		return nil
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if changed && s.OnProfileSaved != nil {
		s.OnProfileSaved(updated)
	}
	writeJSON(w, map[string]string{"status": "excluded", "host": host})
}

func (s *Server) handleTGBridgeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.TGBridge == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		writeJSON(w, map[string]string{"error": "Telegram-мост не инициализирован"})
		return
	}
	var req struct {
		Enabled          *bool   `json:"enabled,omitempty"`
		LANEnabled       *bool   `json:"lan_enabled,omitempty"`
		CustomWorker     *string `json:"custom_worker,omitempty"`
		RegenerateSecret bool    `json:"regenerate_secret,omitempty"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.CustomWorker != nil {
		raw := strings.TrimSpace(*req.CustomWorker)
		if raw != "" {
			norm := tgbridge.NormalizeWorkerHost(raw)
			if norm == "" || !l3engine.IsValidDomain(norm) {
				w.WriteHeader(http.StatusBadRequest)
				writeJSON(w, map[string]string{"error": "некорректный адрес Cloudflare Worker"})
				return
			}
		}
	}

	prevProf := s.Manager.Profile()
	prevRunning := s.TGBridge.Status().Running
	prevCfg := tgbridge.Config{
		Enabled:      !prevProf.TGBridgeDisabled,
		Port:         prevProf.TGBridgePort,
		Secret:       prevProf.TGBridgeSecret,
		CustomWorker: prevProf.TGBridgeWorker,
		LANEnabled:   prevProf.TGBridgeLAN,
	}
	if prevCfg.Port <= 0 {
		prevCfg.Port = tgbridge.DefaultPort
	}

	var st tgbridge.Status
	var bridgeChanged bool
	_, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
		if req.Enabled != nil {
			p.TGBridgeDisabled = !*req.Enabled
		}
		if req.LANEnabled != nil {
			p.TGBridgeLAN = *req.LANEnabled
		}
		if req.CustomWorker != nil {
			raw := strings.TrimSpace(*req.CustomWorker)
			if raw == "" {
				p.TGBridgeWorker = ""
			} else {
				p.TGBridgeWorker = tgbridge.NormalizeWorkerHost(raw)
			}
		}
		if req.RegenerateSecret || strings.TrimSpace(p.TGBridgeSecret) == "" {
			p.TGBridgeSecret = tgbridge.GenerateSecret()
		}
		if p.TGBridgePort <= 0 {
			p.TGBridgePort = tgbridge.DefaultPort
		}
		if err := p.ValidateAndNormalize(); err != nil {
			return err
		}
		nextCfg := tgbridge.Config{
			Enabled:      !p.TGBridgeDisabled,
			Port:         p.TGBridgePort,
			Secret:       p.TGBridgeSecret,
			CustomWorker: p.TGBridgeWorker,
			LANEnabled:   p.TGBridgeLAN,
		}
		if p.TGBridgeDisabled {
			s.TGBridge.SetConfig(nextCfg)
			s.TGBridge.Stop()
			st = s.TGBridge.Status()
			bridgeChanged = true
		} else {
			var serr error
			st, serr = s.TGBridge.Start(nextCfg)
			if serr != nil {
				return serr
			}
			bridgeChanged = true
		}
		return nil
	})
	if err != nil {
		// Roll back live bridge state if persisting the profile failed after modifying the bridge.
		if bridgeChanged {
			if prevRunning && prevCfg.Enabled {
				_, _ = s.TGBridge.Start(prevCfg)
			} else {
				s.TGBridge.SetConfig(prevCfg)
				s.TGBridge.Stop()
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleYTProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.ytProbeBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "проверка YouTube уже выполняется"})
		return
	}
	defer s.ytProbeBusy.Store(false)
	extendWriteDeadline(w, 2*time.Minute)
	var req struct {
		VideoURL string `json:"video_url,omitempty"`
	}
	_ = decodeJSONLimited(w, r, &req)
	res := s.Resolver
	if res == nil {
		res = dns.NewResolver()
	}
	rep := l3engine.ProbeYouTubeClusters(r.Context(), res, req.VideoURL, s.Manager.Profile().BlockedYTClusters)
	writeJSON(w, rep)
}

func (s *Server) handleYTClusters(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Clusters []string `json:"clusters"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	seen := make(map[string]bool, len(req.Clusters))
	clean := make([]string, 0, len(req.Clusters))
	for _, raw := range req.Clusters {
		if cid := dns.NormalizeYTClusterID(raw); cid != "" && !seen[cid] {
			seen[cid] = true
			clean = append(clean, cid)
		}
	}
	updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
		p.BlockedYTClusters = clean
		return nil
	})
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if s.OnProfileSaved != nil {
		s.OnProfileSaved(updated)
	}
	l3engine.FlushWindowsDNS()
	writeJSON(w, map[string]any{"status": "applied", "blocked_yt_clusters": clean})
}

func (s *Server) handleSiteDiagnose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	extendWriteDeadline(w, 60*time.Second)
	var req struct {
		Host string `json:"host"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	res := s.Resolver
	if res == nil {
		res = dns.NewResolver()
	}
	diag := l3engine.DiagnoseSite(r.Context(), res, s.Manager.Profile(), req.Host)
	writeJSON(w, diag)
}

func (s *Server) handleSiteProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.siteProbeBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "подбор стратегии для сайта уже выполняется"})
		return
	}
	defer s.siteProbeBusy.Store(false)
	extendWriteDeadline(w, 3*time.Minute)
	var req struct {
		Host string `json:"host"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	rep, err := s.Synthesizer.ProbeSiteStrategies(r.Context(), req.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, rep)
}

func (s *Server) handleECMPReprobe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	probed, bestRTT := s.Manager.ReprobeECMP()
	writeJSON(w, map[string]any{
		"status":         "ok",
		"probed_servers": probed,
		"best_rtt_ms":    bestRTT,
	})
}

func (s *Server) handleRouterExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, l3engine.BuildRouterExport(s.Manager.Profile()))
}

func (s *Server) handleSiteAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Host       string `json:"host"`
		Action     string `json:"action"` // "add_custom", "add_exclude", "add_quic_drop", "apply_strategy", ...
		Class      string `json:"class,omitempty"`
		StrategyID string `json:"strategy_id,omitempty"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Action == "apply_strategy" {
		sid := strings.TrimSpace(req.StrategyID)
		cls := l3engine.ServiceClass(strings.ToLower(strings.TrimSpace(req.Class)))
		if sid == "" || (sid == "direct_none" && cls != l3engine.ClassGames) {
			http.Error(w, "invalid strategy", http.StatusBadRequest)
			return
		}
		updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
			switch cls {
			case l3engine.ClassYouTube:
				p.YouTubeStrategy = sid
			case l3engine.ClassDiscord:
				p.DiscordStrategy = sid
			case l3engine.ClassCloudflare:
				p.CloudflareStrategy = sid
			case l3engine.ClassGames:
				p.GamesStrategy = sid
			default:
				p.GeneralStrategy = sid
			}
			return nil
		})
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		if s.OnProfileSaved != nil {
			s.OnProfileSaved(updated)
		}
		writeJSON(w, map[string]string{"status": "applied", "action": req.Action, "strategy_id": sid})
		return
	}
	if req.Action == "add_exclude_app" || req.Action == "remove_exclude_app" {
		apps := l3engine.NormalizeExcludeApps([]string{req.Host})
		if len(apps) == 0 {
			http.Error(w, "invalid app name", http.StatusBadRequest)
			return
		}
		targetApp := apps[0]
		updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
			filtered := make([]string, 0, len(p.ExcludeApps))
			for _, a := range l3engine.NormalizeExcludeApps(p.ExcludeApps) {
				if a != targetApp {
					filtered = append(filtered, a)
				}
			}
			if req.Action == "add_exclude_app" {
				filtered = append(filtered, targetApp)
			}
			p.ExcludeApps = filtered
			return nil
		})
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		if s.OnProfileSaved != nil {
			s.OnProfileSaved(updated)
		}
		writeJSON(w, map[string]string{"status": "applied", "app": targetApp, "action": req.Action})
		return
	}
	var host string
	if req.Action == "add_exclude" || req.Action == "remove_exclude" {
		host = l3engine.NormalizeExcludeEntry(req.Host)
	} else {
		host = l3engine.NormalizeHostInput(req.Host)
	}
	if host == "" {
		http.Error(w, "invalid host", http.StatusBadRequest)
		return
	}

	if req.Action == "pin_strategy" || req.Action == "unpin_strategy" {
		if req.Action == "pin_strategy" && strings.TrimSpace(req.StrategyID) == "" {
			http.Error(w, "invalid strategy", http.StatusBadRequest)
			return
		}
		updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
			nextPins := make(map[string]string, len(p.PinnedStrategies)+1)
			for k, v := range p.PinnedStrategies {
				nextPins[k] = v
			}
			if req.Action == "unpin_strategy" {
				delete(nextPins, host)
			} else {
				nextPins[host] = strings.TrimSpace(req.StrategyID)
			}
			if len(nextPins) == 0 {
				p.PinnedStrategies = nil
			} else {
				p.PinnedStrategies = nextPins
			}
			return nil
		})
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		if s.OnProfileSaved != nil {
			s.OnProfileSaved(updated)
		}
		writeJSON(w, map[string]string{"status": "applied", "host": host, "action": req.Action, "strategy_id": req.StrategyID})
		return
	}

	filterOut := func(list []string, target string) []string {
		out := make([]string, 0, len(list))
		for _, item := range list {
			if !strings.EqualFold(strings.TrimSpace(item), target) {
				out = append(out, item)
			}
		}
		return out
	}

	updated, err := s.Manager.MutateProfile(func(p *l3engine.Profile) error {
		switch req.Action {
		case "add_custom":
			p.ExcludeDomains = filterOut(p.ExcludeDomains, host)
			p.CustomDomains = append(filterOut(p.CustomDomains, host), host)
		case "remove_custom":
			p.CustomDomains = filterOut(p.CustomDomains, host)
		case "add_exclude":
			p.CustomDomains = filterOut(p.CustomDomains, host)
			p.ExcludeDomains = append(filterOut(p.ExcludeDomains, host), host)
		case "remove_exclude":
			p.ExcludeDomains = filterOut(p.ExcludeDomains, host)
		case "add_quic_drop":
			p.QUICDropDomains = append(filterOut(p.QUICDropDomains, host), host)
		case "remove_quic_drop":
			p.QUICDropDomains = filterOut(p.QUICDropDomains, host)
		default:
			return fmt.Errorf("unknown action")
		}
		return nil
	})
	if err != nil {
		code := http.StatusBadRequest
		writeJSONCode(w, code, map[string]string{"error": err.Error()})
		return
	}
	if s.OnProfileSaved != nil {
		s.OnProfileSaved(updated)
	}
	writeJSON(w, map[string]string{"status": "applied", "host": host, "action": req.Action})
}

func (s *Server) handleAICheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.aiProbeBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "проверка ИИ уже выполняется"})
		return
	}
	defer s.aiProbeBusy.Store(false)
	extendWriteDeadline(w, 90*time.Second)
	var checks []dns.AIServiceCheck
	if s.CheckAIFunc != nil {
		checks = s.CheckAIFunc(r.Context())
	}
	var aiSt dns.AIProviderStatus
	if s.AIStatusFunc != nil {
		aiSt = s.AIStatusFunc()
	}
	writeJSON(w, map[string]any{"status": aiSt, "services": checks})
}

func (s *Server) handleAIRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.aiProbeBusy.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "обновление ИИ уже выполняется"})
		return
	}
	defer s.aiProbeBusy.Store(false)
	extendWriteDeadline(w, 90*time.Second)
	if s.RefreshAIFunc != nil {
		s.RefreshAIFunc(r.Context())
	}
	var checks []dns.AIServiceCheck
	if s.CheckAIFunc != nil {
		checks = s.CheckAIFunc(r.Context())
	}
	var aiSt dns.AIProviderStatus
	if s.AIStatusFunc != nil {
		aiSt = s.AIStatusFunc()
	}
	writeJSON(w, map[string]any{"status": aiSt, "services": checks})
}

func (s *Server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	var err error
	if req.Enabled {
		exe, eerr := os.Executable()
		if eerr != nil {
			err = eerr
		} else {
			err = autostart.Enable(exe)
		}
	} else {
		err = autostart.Disable()
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"enabled": autostart.IsEnabled()})
}

func isSafeOpenURL(raw string) bool {
	if len(raw) == 0 || len(raw) > 2048 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == ' ' {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "tg":
		return strings.EqualFold(u.Host, "proxy")
	case "https":
		return u.Hostname() != ""
	case "http":
		return isLoopbackHost(u.Host)
	default:
		return false
	}
}

func (s *Server) handleOpenURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	raw := strings.TrimSpace(req.URL)
	if raw == "" || !isSafeOpenURL(raw) {
		http.Error(w, "scheme not allowed", http.StatusForbidden)
		return
	}
	if s.OnOpenURL != nil {
		if err := s.OnOpenURL(raw); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, map[string]string{"status": "opened"})
}

func (s *Server) handleStopConflicts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var stopped []string
	var err error
	if s.OnStopConflicts != nil {
		stopped, err = s.OnStopConflicts()
	} else if s.Guard != nil {
		stopped, err = s.Guard.StopConflictingServices()
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "stopped": stopped})
}

func (s *Server) handleStopVPNs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var stopped []string
	var err error
	if s.OnStopVPNs != nil {
		stopped, err = s.OnStopVPNs()
	} else if s.Guard != nil {
		stopped, err = s.Guard.StopConflictingVPNs()
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"status": "ok", "stopped": stopped})
}

func (s *Server) handleRestoreDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OnRestoreDNS != nil {
		if err := s.OnRestoreDNS(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, map[string]string{"status": "restored"})
}

func (s *Server) handleNetThrottle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.OnSetNetThrottle == nil {
		w.WriteHeader(http.StatusNotImplemented)
		writeJSON(w, map[string]string{"error": "недоступно в этой сборке"})
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONLimited(w, r, &req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	st, err := s.OnSetNetThrottle(req.Enabled)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleFullUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.uninstalling.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "удаление уже выполняется"})
		return
	}
	writeJSON(w, map[string]string{"status": "uninstalling"})
	if s.OnFullUninstall != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			_ = s.OnFullUninstall()
		}()
	}
}

var (
	tokenQueryRedactRe = regexp.MustCompile(`(?i)kordon_token=[0-9a-f]+`)
	tgSecretRedactRe   = regexp.MustCompile(`(?i)(secret=)[0-9a-f]{16,}`)
)

func replaceCaseInsensitive(src, old, repl string) string {
	if old == "" {
		return src
	}
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(old))
	if err != nil {
		return strings.ReplaceAll(src, old, repl)
	}
	return re.ReplaceAllLiteralString(src, repl)
}

func sanitizeReportText(text string) string {
	out := text
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out = replaceCaseInsensitive(out, home, "%USERPROFILE%")
		out = replaceCaseInsensitive(out, strings.ReplaceAll(home, `\`, `/`), "%USERPROFILE%")
	}
	if user := os.Getenv("USERNAME"); user != "" && len(user) >= 3 {
		out = replaceCaseInsensitive(out, `\`+user+`\`, `\%USERNAME%\`)
		out = replaceCaseInsensitive(out, `/`+user+`/`, `/%USERNAME%/`)
	}
	out = tokenQueryRedactRe.ReplaceAllString(out, "kordon_token=%REDACTED%")
	out = tgSecretRedactRe.ReplaceAllString(out, "${1}%REDACTED%")
	return out
}

func (s *Server) handleDiagnosticsReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.Manager.Status()
	var ac anticheat.Status
	if s.Guard != nil {
		ac = s.Guard.Status()
	}
	var coexSt CoexistStatus
	if s.CoexistStatusFunc != nil {
		coexSt = s.CoexistStatusFunc()
		if coexSt.Active {
			ac.ActiveVPN = anticheat.FilterCoexistingVPNs(ac.ActiveVPN, coexSt.App)
		}
	}
	netSig := l3engine.DetectNetworkSignature()
	sysDiag := l3engine.ReadSystemDiagSnapshot(netSig.LocalIP)
	health, healthAt := s.Synthesizer.LastHealth()
	localDNS := s.LocalDNSOn
	if s.LocalDNSFunc != nil {
		localDNS = s.LocalDNSFunc()
	}

	formatDomainSample := func(list []string, limit int) string {
		if len(list) == 0 {
			return ""
		}
		if len(list) <= limit {
			return strings.Join(list, ", ")
		}
		return fmt.Sprintf("%s ... (+%d)", strings.Join(list[:limit], ", "), len(list)-limit)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "=== Kordon Diagnostic Report ===\n")
	fmt.Fprintf(&b, "Version: %s (%s/%s)\n", updater.CurrentVersion, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(&b, "Generated: %s\n", time.Now().Format(time.RFC3339))
	if sysDiag.OSVersion != "" {
		fmt.Fprintf(&b, "OS: %s\n", sysDiag.OSVersion)
	}
	if sysDiag.WinDivertStartType != "" {
		fmt.Fprintf(&b, "WinDivertService: %s\n", sysDiag.WinDivertStartType)
	}
	fmt.Fprintf(&b, "Network: iface=%q subnet=%q\n", netSig.InterfaceName, netSig.Subnet)
	if sysDiag.AdapterDNSv4 != "" {
		fmt.Fprintf(&b, "AdapterDNSv4: %s\n", sysDiag.AdapterDNSv4)
	}
	fmt.Fprintf(&b, "WinINETProxy: enabled=%v server=%q\n", sysDiag.WinINETProxyEnabled, sysDiag.WinINETProxyServer)
	fmt.Fprintf(&b, "Engine: running=%v paused_ac=%v (%s) local_dns=%v\n", st.Running, st.PausedAntiCheat, st.PausedBy, localDNS)
	if st.LastError != "" {
		fmt.Fprintf(&b, "LastError: %s\n", st.LastError)
	}
	p := st.Profile
	fmt.Fprintf(&b, "Profile (v%d): YT=%s DC=%s CF=%s GM=%s GEN=%s Brain=%v Voice=%s GameUDP=%s WS=%s Cov=%s AI=%v Twitch=%v Spotify=%v NoDriver=%v\n",
		p.SynthVersion, p.YouTubeStrategy, p.DiscordStrategy, p.CloudflareStrategy, p.GamesStrategy, p.GeneralStrategy, !p.DisableAntiDropECH,
		p.DiscordVoiceMode, p.GameFilterMode, p.YouTubeWSMode, p.CoverageMode, p.AIUnlockEnabled, p.TwitchUnlockEnabled, p.SpotifyUnlockEnabled(), !p.DisableNoDriverFallback)
	if !p.LastSynthesized.IsZero() {
		fmt.Fprintf(&b, "LastSynthesized: %s\n", p.LastSynthesized.Format(time.RFC3339))
	}
	if len(p.FallbackStrategies) > 0 {
		var fbParts []string
		for _, cls := range []l3engine.ServiceClass{l3engine.ClassYouTube, l3engine.ClassDiscord, l3engine.ClassCloudflare, l3engine.ClassGames, l3engine.ClassGeneral} {
			if chain := p.FallbackStrategies[cls]; len(chain) > 0 {
				fbParts = append(fbParts, fmt.Sprintf("%s=[%s]", cls, strings.Join(chain, ",")))
			}
		}
		if len(fbParts) > 0 {
			fmt.Fprintf(&b, "Fallbacks: %s\n", strings.Join(fbParts, " "))
		}
	}
	if s.NoDriverStatusFunc != nil {
		nd := s.NoDriverStatusFunc()
		if nd.Running {
			fmt.Fprintf(&b, "NoDriverProxy: running=true addr=%s handled=%d\n", nd.ListenAddr, nd.HandledConns)
		}
	}
	if s.AIStatusFunc != nil {
		ai := s.AIStatusFunc()
		fmt.Fprintf(&b, "AI: enabled=%v provider=%q ip=%s ping=%dms\n", ai.Enabled, ai.Provider, ai.ProxyIP, ai.PingMs)
	}
	if s.TwitchStatusFunc != nil {
		tw := s.TwitchStatusFunc()
		fmt.Fprintf(&b, "Twitch: enabled=%v provider=%q ip=%s ping=%dms\n", tw.Enabled, tw.Provider, tw.ProxyIP, tw.PingMs)
	}
	if s.SpotifyStatusFunc != nil {
		sp := s.SpotifyStatusFunc()
		fmt.Fprintf(&b, "Spotify: enabled=%v provider=%q ip=%s ping=%dms\n", sp.Enabled, sp.Provider, sp.ProxyIP, sp.PingMs)
	}
	if s.TGBridge != nil {
		tb := s.TGBridge.Status()
		fmt.Fprintf(&b, "TGBridge: running=%v port=%d lan=%v route=%q conns=%d/%d h2_req=%d h2_rep=%d h2_rot=%d h2_err=%d last_err=%q\n",
			tb.Running, tb.Port, tb.LANEnabled, tb.ActiveRoute, tb.ActiveConns, tb.TotalConns,
			tb.H2Requests, tb.H2Replays, tb.H2Rotations, tb.H2Errors, tb.LastError)
	}
	if s.TCPBoostStatusFunc != nil {
		tb := s.TCPBoostStatusFunc()
		fmt.Fprintf(&b, "TCPBoost: running=%v addr=%s conns=%d/%d failovers=%d last_win=%s(%dms) up=%dB\n",
			tb.Running, tb.ListenAddr, tb.ActiveConns, tb.TotalConns, tb.Failovers, tb.LastWinnerIP, tb.LastWinnerRTTMs, tb.BytesUp)
	}
	if s.IPv6GuardFunc != nil {
		fmt.Fprintf(&b, "IPv6Guard: active=%v\n", s.IPv6GuardFunc())
	}
	fmt.Fprintf(&b, "CustomDomains=%d ExcludeDomains=%d QUICDropDomains=%d\n",
		len(p.CustomDomains), len(p.ExcludeDomains), len(p.QUICDropDomains))
	if sample := formatDomainSample(p.CustomDomains, 20); sample != "" {
		fmt.Fprintf(&b, "CustomList: %s\n", sample)
	}
	if sample := formatDomainSample(p.ExcludeDomains, 20); sample != "" {
		fmt.Fprintf(&b, "ExcludeList: %s\n", sample)
	}
	gfErrPart := ""
	if st.GameFilter.LastError != "" {
		gfErrPart = fmt.Sprintf(" gf_err=%q", st.GameFilter.LastError)
	}
	fmt.Fprintf(&b, "GameFilter: running=%v bypassed=%d ecmp_flows=%d ecmp_rtt=%dms game_ecmp=%d (%dms) dscp=%s(v=%d,g=%d)%s\n",
		st.GameFilter.Running, st.GameFilter.BypassedServers, st.GameFilter.ECMPMappedFlows, st.GameFilter.ECMPBestRTTMs,
		st.GameFilter.GameECMPMappedFlows, st.GameFilter.GameECMPBestRTTMs,
		st.GameFilter.DSCPStatus, st.GameFilter.DSCPVoice, st.GameFilter.DSCPGame, gfErrPart)
	if s.NetThrottleStatusFunc != nil {
		nt := s.NetThrottleStatusFunc()
		fmt.Fprintf(&b, "NetThrottle: enabled=%v reboot_required=%v managed=%v val=%d\n",
			nt.Enabled, nt.RebootRequired, nt.Managed, nt.CurrentValue)
	}
	fmt.Fprintf(&b, "Conflicts=%v ActiveVPN=%q ActiveGame=%q\n", ac.Conflicts, ac.ActiveVPN, ac.ActiveGame)
	if coexSt.Active {
		fmt.Fprintf(&b, "Coexistence: active=%v app=%q mode=%q ips=%d nic=%q(idx=%d) dns_paused=%v\n",
			coexSt.Active, coexSt.App, coexSt.Mode, coexSt.ExcludedIPs, coexSt.BoundNIC, coexSt.BoundIfIndex, coexSt.DNSPaused)
	}
	nrptList := l3engine.ListNRPTConflicts()
	if len(nrptList) == 0 {
		fmt.Fprintf(&b, "NRPT: clean (0 external rules)\n")
	} else {
		fmt.Fprintf(&b, "NRPT: %d external rules\n", len(nrptList))
		limit := len(nrptList)
		if limit > 16 {
			limit = 16
		}
		for _, m := range nrptList[:limit] {
			fmt.Fprintf(&b, "  - %s -> %s\n", m.Namespace, func() string {
				if m.Comment != "" {
					return m.Comment + " -> " + m.Servers
				}
				return m.Servers
			}())
		}
	}

	if len(health) > 0 {
		fmt.Fprintf(&b, "\n--- Health (%s) ---\n", healthAt.Format("15:04:05"))
		for _, h := range health {
			ms := h.PingMs
			if ms == 0 {
				ms = h.LatencyMs
			}
			if h.OK {
				fmt.Fprintf(&b, "OK   %-24s %4dms (%dB)\n", h.Host, ms, h.BytesRead)
			} else {
				fmt.Fprintf(&b, "FAIL %-24s err=%s\n", h.Host, h.Error)
			}
		}
	}

	if s.Logs != nil {
		lines := s.Logs.Lines()
		if len(lines) > 120 {
			lines = lines[len(lines)-120:]
		}
		fmt.Fprintf(&b, "\n--- Recent Logs (%d) ---\n", len(lines))
		for _, ln := range lines {
			b.WriteString(ln)
			b.WriteByte('\n')
		}
	}

	if s.DataDir != "" {
		for _, name := range []string{"kordon-crash.log", "kordon-ui-crash.log"} {
			if raw, err := winsys.ReadFileBoundedNoReparse(filepath.Join(s.DataDir, name), 4<<20); err == nil && len(raw) > 0 {
				const maxTail = 8192
				if len(raw) > maxTail {
					raw = raw[len(raw)-maxTail:]
				}
				fmt.Fprintf(&b, "\n--- Crash Log (%s) ---\n%s\n", name, strings.TrimSpace(string(raw)))
			}
		}
	}

	writeJSON(w, map[string]string{"report": sanitizeReportText(b.String())})
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	extendWriteDeadline(w, 45*time.Second)
	var (
		info *updater.UpdateInfo
		err  error
	)
	if s.UpdateMonitor != nil {
		info, err = s.UpdateMonitor.CheckNow(r.Context())
	} else {
		info, err = updater.CheckLatest(r.Context())
	}
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, info)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !updater.IsConfigured() {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "репозиторий обновлений не настроен в этой сборке"})
		return
	}
	if !s.updateApplying.CompareAndSwap(false, true) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]string{"error": "обновление уже выполняется"})
		return
	}
	committed := false
	defer func() {
		// Keep updateApplying locked once the binary swap commits so no second update can race restart.
		if !committed {
			s.updateApplying.Store(false)
		}
	}()

	extendWriteDeadline(w, 4*time.Minute)
	baseCtx := s.baseCtx
	if baseCtx == nil {
		baseCtx = r.Context()
	}
	dlCtx, cancel := context.WithTimeout(baseCtx, 3*time.Minute)
	defer cancel()

	var (
		info *updater.UpdateInfo
		err  error
	)
	if s.UpdateMonitor != nil {
		info, err = s.UpdateMonitor.CheckNow(dlCtx)
	} else {
		info, err = updater.CheckLatest(dlCtx)
	}
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if !info.UpdateAvailable || info.DownloadURL == "" {
		writeJSON(w, map[string]string{"status": "up_to_date"})
		return
	}
	exe, err := os.Executable()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	tmpF, err := os.CreateTemp(filepath.Dir(exe), "Kordon-update-*.exe")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	tmpNew := tmpF.Name()
	_ = tmpF.Close()
	defer func() {
		if !committed {
			_ = os.Remove(tmpNew)
		}
	}()
	if err := updater.DownloadAndVerify(dlCtx, info, tmpNew); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	if err := updater.ValidateWindowsPE64(tmpNew); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		writeJSON(w, map[string]string{"error": "проверка бинарного файла обновления не пройдена: " + err.Error()})
		return
	}
	if err := updater.ApplyExeSwap(exe, tmpNew); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	committed = true
	relaunching := s.OnUpdateRestart != nil
	writeJSON(w, map[string]any{
		"status":      "updated",
		"version":     info.LatestVersion,
		"relaunching": relaunching,
	})
	if s.OnUpdateRestart != nil {
		go func() {
			time.Sleep(350 * time.Millisecond)
			s.OnUpdateRestart(exe)
		}()
	} else if s.OnShutdown != nil {
		go func() {
			time.Sleep(400 * time.Millisecond)
			s.OnShutdown()
		}()
	}
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]string{"status": "shutting_down"})
	if s.OnShutdown != nil {
		go s.OnShutdown()
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONCode(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func securityMiddleware(next http.Handler) http.Handler {
	return securityMiddlewareWithToken(next, "")
}

func setSecurityHeaders(w http.ResponseWriter, isAPI bool) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	if isAPI {
		h.Set("Cache-Control", "no-store")
	}
}

func tokenMatches(got, want string) bool {
	if want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func hasValidSessionAuth(r *http.Request, expectedToken string) bool {
	if tokenMatches(strings.TrimSpace(r.Header.Get(tokenHeaderName)), expectedToken) {
		return true
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && tokenMatches(c.Value, expectedToken) {
		return true
	}
	return false
}

// securityMiddlewareWithToken blocks DNS rebinding (non-loopback Host headers), cross-port
// loopback CSRF (exact Origin host+port match + Sec-Fetch-Site check + X-Kordon-UI header),
// and unauthorized local process access via per-session cryptographic token auth.
func securityMiddlewareWithToken(next http.Handler, expectedToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		setSecurityHeaders(w, isAPI || r.URL.Path == "/")

		if !isLoopbackHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "forbidden fetch site", http.StatusForbidden)
			return
		}
		if orig := r.Header.Get("Origin"); orig != "" {
			u, err := url.Parse(orig)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !isLoopbackHost(u.Host) || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}

		if expectedToken != "" {
			if isAPI {
				if !hasValidSessionAuth(r, expectedToken) {
					writeJSONCode(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
					return
				}
			} else {
				if r.Method == http.MethodGet && r.URL.Query().Has(tokenQueryParam) {
					qTok := r.URL.Query().Get(tokenQueryParam)
					if tokenMatches(qTok, expectedToken) {
						http.SetCookie(w, &http.Cookie{
							Name:     sessionCookieName,
							Value:    expectedToken,
							Path:     "/",
							HttpOnly: true,
							SameSite: http.SameSiteStrictMode,
						})
						http.Redirect(w, r, "/", http.StatusFound)
						return
					}
				}
				if (r.URL.Path == "/" || r.URL.Path == "/index.html") && !hasValidSessionAuth(r, expectedToken) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Kordon — доступ ограничен</title><style>body{background:#171719;color:#e5e5e7;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:420px;padding:28px;border:1px solid #323237;border-radius:10px;background:#1e1e21}h1{font-size:18px;margin:0 0 10px}p{font-size:14px;line-height:1.5;color:#b4b4bb;margin:0}</style></head><body><main><h1>Сессия панели Kordon не авторизована</h1><p>Откройте Kordon через иконку в системном трее Windows (или перезапустите приложение), чтобы получить защищённый ключ сессии.</p></main></body></html>`))
					return
				}
			}
		}

		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("X-Kordon-UI") != "1" {
				http.Error(w, "missing CSRF header", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(hostport string) bool {
	if hostport == "" {
		return false
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
