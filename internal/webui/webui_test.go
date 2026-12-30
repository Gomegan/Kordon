package webui

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"kordon/internal/anticheat"
	"kordon/internal/dns"
	"kordon/internal/l3engine"
	"kordon/internal/tgbridge"
)

func TestSecurityMiddlewareBlocksCSRFAndDNSRebinding(t *testing.T) {
	handler := securityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Valid local GET
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for local GET, got %d", rec.Code)
	}

	// 2. DNS rebinding attack (foreign Host header)
	req = httptest.NewRequest(http.MethodGet, "http://evil.attacker.com:10809/api/status", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host header, got %d", rec.Code)
	}

	// 3. Cross-site POST without X-Kordon-UI header (classic browser no-cors CSRF)
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/shutdown", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for POST missing X-Kordon-UI, got %d", rec.Code)
	}

	// 4. Cross-site POST with foreign Origin header
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/shutdown", nil)
	req.Header.Set("X-Kordon-UI", "1")
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d", rec.Code)
	}

	// 5. Legitimate local UI POST
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/l3/start", nil)
	req.Header.Set("X-Kordon-UI", "1")
	req.Header.Set("Origin", "http://127.0.0.1:10809")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for legitimate UI POST, got %d", rec.Code)
	}
}

func TestOpenURLAllowsOnlySafeSchemes(t *testing.T) {
	var opened string
	srv := &Server{
		OnOpenURL: func(raw string) error {
			opened = raw
			return nil
		},
	}

	// Allowed: tg:// proxy link
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/open-url", strings.NewReader(`{"url":"tg://proxy?server=1.2.3.4&port=443&secret=ee123"}`))
	rec := httptest.NewRecorder()
	srv.handleOpenURL(rec, req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(opened, "tg://proxy") {
		t.Fatalf("expected 200 for tg:// link, got %d (%q)", rec.Code, opened)
	}

	// Blocked: file://, javascript:, cmd injection
	for _, bad := range []string{`file:///C:/Windows/win.ini`, `javascript:alert(1)`, `http://evil.com/x`} {
		opened = ""
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/open-url", strings.NewReader(`{"url":"`+bad+`"}`))
		rec = httptest.NewRecorder()
		srv.handleOpenURL(rec, req)
		if rec.Code != http.StatusForbidden || opened != "" {
			t.Fatalf("expected 403 for %q, got %d (opened=%q)", bad, rec.Code, opened)
		}
	}
}

func TestEmbeddedUIMatchesBackendJSONContracts(t *testing.T) {
	raw, err := embeddedUI.ReadFile("ui/index.html")
	if err != nil {
		t.Fatalf("read embedded ui/index.html: %v", err)
	}
	html := string(raw)

	// Guard against regression of tgproxy.ProxyEntry, dns.AIServiceCheck, Stage 2, and auto-update dialog contracts
	for _, mustContain := range []string{
		"p.host", "p.ping_ms", "p.tg_link", "p.fake_tls", "s.ping_ms",
		"/api/vpns/stop", "/api/site/probe", "/api/ecmp/reprobe", "/api/export/router", "disable_nodriver_fallback",
		"st.update", "updateDialog", "uninstallDialog", "/api/update/apply", "res.relaunching",
		"/api/tgbridge/config", "/api/yt/probe", "/api/yt/clusters", "add_exclude_app", "pin_strategy", "unpin_strategy", "st.tg_bridge", "st.coexistence",
	} {
		if !strings.Contains(html, mustContain) {
			t.Errorf("ui/index.html missing expected backend JSON/API contract %q", mustContain)
		}
	}
	for _, mustNotContain := range []string{"p.server", "p.tg_url", "p.is_ee"} {
		if strings.Contains(html, mustNotContain) {
			t.Errorf("ui/index.html contains stale/invalid Telegram proxy field %q", mustNotContain)
		}
	}
}

func TestListenWithFallbackBypassesBusyPort(t *testing.T) {
	// Occupy a local port (simulating v2rayN holding 127.0.0.1:10809)
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind blocker: %v", err)
	}
	defer blocker.Close()

	busyAddr := blocker.Addr().String()
	ln, boundAddr, err := ListenWithFallback(busyAddr)
	if err != nil {
		t.Fatalf("ListenWithFallback(%q) failed: %v", busyAddr, err)
	}
	defer ln.Close()

	if boundAddr == "" || boundAddr == busyAddr {
		t.Fatalf("expected fallback to a different free loopback port, got %q (busy=%q)", boundAddr, busyAddr)
	}
	if !strings.HasPrefix(boundAddr, "127.0.0.1:") {
		t.Fatalf("expected 127.0.0.1 loopback address, got %q", boundAddr)
	}
}

func TestV110APIEndpointsTGBridgePinningAppsAndYTClusters(t *testing.T) {
	dir := t.TempDir()
	mgr := l3engine.NewManager(dir, filepath.Join(dir, "profile.json"))
	br := tgbridge.New(nil)
	defer br.Stop()

	var savedProf l3engine.Profile
	srv := &Server{
		Manager:  mgr,
		TGBridge: br,
		OnProfileSaved: func(p l3engine.Profile) {
			savedProf = p
		},
	}

	// 1. Exclude app via /api/site/action
	rec := httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"C:\\Steam\\Steam.exe","action":"add_exclude_app"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("add_exclude_app HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if len(savedProf.ExcludeApps) != 1 || savedProf.ExcludeApps[0] != "steam.exe" {
		t.Fatalf("expected ExcludeApps=[steam.exe], got %v", savedProf.ExcludeApps)
	}

	// 2. Pin and unpin single domain strategy
	rec = httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"https://Example.ORG/foo","action":"pin_strategy","strategy_id":"fake_tcpseg_md5"}`)))
	if rec.Code != http.StatusOK || savedProf.PinnedStrategies["example.org"] != "fake_tcpseg_md5" {
		t.Fatalf("pin_strategy failed: code=%d pins=%v", rec.Code, savedProf.PinnedStrategies)
	}
	rec = httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"example.org","action":"unpin_strategy"}`)))
	if rec.Code != http.StatusOK || len(savedProf.PinnedStrategies) != 0 {
		t.Fatalf("unpin_strategy failed: code=%d pins=%v", rec.Code, savedProf.PinnedStrategies)
	}

	// 3. YouTube GGC cluster blocklist (validates strict sn-<cluster> filter, rejects apex)
	rec = httptest.NewRecorder()
	srv.handleYTClusters(rec, httptest.NewRequest(http.MethodPost, "/api/yt/clusters", strings.NewReader(`{"clusters":["googlevideo.com","sn-bad17k","rr4---sn-dead99.googlevideo.com"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleYTClusters HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if len(savedProf.BlockedYTClusters) != 2 || savedProf.BlockedYTClusters[0] != "sn-bad17k" || savedProf.BlockedYTClusters[1] != "sn-dead99" {
		t.Fatalf("unexpected BlockedYTClusters: %v", savedProf.BlockedYTClusters)
	}

	// 4. Local Telegram Bridge config start + custom worker + stop
	rec = httptest.NewRecorder()
	srv.handleTGBridgeConfig(rec, httptest.NewRequest(http.MethodPost, "/api/tgbridge/config", strings.NewReader(`{"enabled":true,"custom_worker":"https://My-TG.Workers.Dev/"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("handleTGBridgeConfig start HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var tbSt tgbridge.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &tbSt); err != nil {
		t.Fatalf("decode tgbridge status: %v", err)
	}
	if !tbSt.Running || tbSt.CustomWorker != "my-tg.workers.dev" || !strings.HasPrefix(tbSt.TGLink, "tg://proxy?server=127.0.0.1&port=") {
		t.Fatalf("unexpected tgbridge status: %+v", tbSt)
	}

	rec = httptest.NewRecorder()
	srv.handleTGBridgeConfig(rec, httptest.NewRequest(http.MethodPost, "/api/tgbridge/config", strings.NewReader(`{"enabled":false}`)))
	if rec.Code != http.StatusOK || br.Status().Running {
		t.Fatalf("expected tgbridge stopped, code=%d running=%v", rec.Code, br.Status().Running)
	}

	// 5. Site Doctor apply_strategy for ClassGames updates GamesStrategy (never overwrites GeneralStrategy!)
	origGen := mgr.Profile().GeneralStrategy
	rec = httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"sc0ak.rbxcdn.com","action":"apply_strategy","class":"games","strategy_id":"fake_clone_autottl"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply_strategy(games) HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if savedProf.GamesStrategy != "fake_clone_autottl" {
		t.Fatalf("expected GamesStrategy=fake_clone_autottl, got %q", savedProf.GamesStrategy)
	}
	if savedProf.GeneralStrategy != origGen {
		t.Fatalf("apply_strategy(games) must NOT overwrite GeneralStrategy (want %q, got %q)", origGen, savedProf.GeneralStrategy)
	}

	// 5b. direct_none is allowed for ClassGames, but still rejected for non-games classes
	rec = httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"www.roblox.com","action":"apply_strategy","class":"games","strategy_id":"direct_none"}`)))
	if rec.Code != http.StatusOK || savedProf.GamesStrategy != "direct_none" {
		t.Fatalf("expected direct_none accepted for ClassGames, code=%d games=%q", rec.Code, savedProf.GamesStrategy)
	}
	rec = httptest.NewRecorder()
	srv.handleSiteAction(rec, httptest.NewRequest(http.MethodPost, "/api/site/action", strings.NewReader(`{"host":"instagram.com","action":"apply_strategy","class":"general","strategy_id":"direct_none"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected direct_none rejected for ClassGeneral, got HTTP %d", rec.Code)
	}
}

func TestNetThrottleAPIEndpointAndStatus(t *testing.T) {
	dir := t.TempDir()
	mgr := l3engine.NewManager(dir, filepath.Join(dir, "profile.json"))
	synth := l3engine.NewSynthesizer(mgr, nil)
	guard := anticheat.NewGuard()

	state := l3engine.NetThrottleStatus{
		Supported:    true,
		Enabled:      false,
		CurrentValue: l3engine.NetThrottleDefaultValue,
		HasValue:     true,
	}
	var calls int
	srv := &Server{
		Manager:     mgr,
		Synthesizer: synth,
		Guard:       guard,
		NetThrottleStatusFunc: func() l3engine.NetThrottleStatus {
			return state
		},
		OnSetNetThrottle: func(enabled bool) (l3engine.NetThrottleStatus, error) {
			calls++
			state.Enabled = enabled
			state.Managed = enabled
			state.RebootRequired = enabled
			if enabled {
				state.CurrentValue = l3engine.NetThrottleDisabledValue
			} else {
				state.CurrentValue = l3engine.NetThrottleDefaultValue
			}
			return state, nil
		},
	}

	// GET on /api/system/net-throttle must be rejected with 405
	rec := httptest.NewRecorder()
	srv.handleNetThrottle(rec, httptest.NewRequest(http.MethodGet, "/api/system/net-throttle", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /api/system/net-throttle, got %d", rec.Code)
	}

	// POST enables and returns updated NetThrottleStatus
	rec = httptest.NewRecorder()
	srv.handleNetThrottle(rec, httptest.NewRequest(http.MethodPost, "/api/system/net-throttle", strings.NewReader(`{"enabled":true}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/system/net-throttle HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var got l3engine.NetThrottleStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode net-throttle response: %v", err)
	}
	if calls != 1 || !got.Enabled || !got.Managed || !got.RebootRequired {
		t.Fatalf("unexpected POST net-throttle result: calls=%d st=%+v", calls, got)
	}

	// /api/status must expose net_throttle field matching live state
	rec = httptest.NewRecorder()
	srv.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var statusPayload struct {
		NetThrottle l3engine.NetThrottleStatus `json:"net_throttle"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if !statusPayload.NetThrottle.Enabled || !statusPayload.NetThrottle.RebootRequired || statusPayload.NetThrottle.CurrentValue != l3engine.NetThrottleDisabledValue {
		t.Fatalf("unexpected net_throttle in /api/status: %+v", statusPayload.NetThrottle)
	}
}

func TestHandleStatusExposesCoexistenceAndFiltersAmbiVPN(t *testing.T) {
	dir := t.TempDir()
	mgr := l3engine.NewManager(dir, filepath.Join(dir, "profile.json"))
	srv := &Server{
		Manager:     mgr,
		Synthesizer: l3engine.NewSynthesizer(mgr, nil),
		Guard:       anticheat.NewGuard(),
		CoexistStatusFunc: func() CoexistStatus {
			return CoexistStatus{
				Active:        true,
				App:           "Ambi VPN",
				Mode:          "proxy_only",
				ProxyPort:     17808,
				ExcludedIPs:   32,
				BoundNIC:      "Ethernet",
				BoundIfIndex:  3,
				IfIdxIsolated: true,
			}
		},
	}

	rec := httptest.NewRecorder()
	srv.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Coexistence CoexistStatus    `json:"coexistence"`
		AntiCheat   anticheat.Status `json:"anticheat"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if !payload.Coexistence.Active || payload.Coexistence.App != "Ambi VPN" || payload.Coexistence.Mode != "proxy_only" || payload.Coexistence.ExcludedIPs != 32 {
		t.Fatalf("unexpected coexistence in /api/status: %+v", payload.Coexistence)
	}
	if strings.Contains(payload.AntiCheat.ActiveVPN, "Ambi VPN") || strings.Contains(payload.AntiCheat.ActiveVPN, "sing-box TUN") || strings.Contains(payload.AntiCheat.ActiveVPN, "Xray VPN") {
		t.Fatalf("expected coordinated Ambi VPN labels filtered out of active_vpn, got %q", payload.AntiCheat.ActiveVPN)
	}
	if got := anticheat.FilterCoexistingVPNs("Ambi VPN, sing-box TUN, WireGuard", payload.Coexistence.App); got != "WireGuard" {
		t.Fatalf("expected unrelated WireGuard warning preserved, got %q", got)
	}
}

func TestDiagnosticsReportIncludesTGBridgeNRPTAndRedactsSecret(t *testing.T) {
	dir := t.TempDir()
	mgr := l3engine.NewManager(dir, filepath.Join(dir, "profile.json"))
	prof := mgr.Profile()
	const secret = "supersecretvalue1234567890abcdef"
	prof.TGBridgeSecret = secret
	prof.FallbackStrategies = map[l3engine.ServiceClass][]string{
		l3engine.ClassYouTube: {"fake_seqack_disorder", "fake_ts_up"},
	}
	if err := mgr.UpdateProfile(prof); err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}

	tb := tgbridge.New(nil)
	srv := &Server{
		Manager:     mgr,
		Synthesizer: l3engine.NewSynthesizer(mgr, nil),
		Guard:       anticheat.NewGuard(),
		TGBridge:    tb,
		SpotifyStatusFunc: func() dns.AIProviderStatus {
			return dns.AIProviderStatus{Enabled: true, Checked: true, Provider: "geodema.love", ProxyIP: "2.27.169.10", PingMs: 250}
		},
	}

	rec := httptest.NewRecorder()
	srv.handleDiagnosticsReport(rec, httptest.NewRequest(http.MethodPost, "/api/diagnostics/report", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/diagnostics/report HTTP %d: %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Report string `json:"report"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode report JSON: %v", err)
	}
	for _, must := range []string{"TGBridge:", "NRPT:", "Fallbacks:", "WinINETProxy:", "Spotify=true", "Spotify: enabled=true"} {
		if !strings.Contains(resp.Report, must) {
			t.Errorf("expected diagnostics report to contain %q, got:\n%s", must, resp.Report)
		}
	}
	if strings.Contains(resp.Report, secret) {
		t.Fatalf("diagnostics report leaked TGBridgeSecret!")
	}
}

func TestSecurityMiddlewareTokenAuthAndExactOrigin(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h := securityMiddlewareWithToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), tok)

	// 1. Missing token on /api/status -> 401 + security headers
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}

	// 2. GET /?kordon_token= sets HttpOnly SameSite=Strict cookie & 302 redirects to /
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/?kordon_token="+tok, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("expected 302 -> /, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookie: %+v", cookies)
	}

	// 3. Valid cookie on /api/status -> 200
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/status", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid cookie, got %d", rec.Code)
	}

	// 4. Valid X-Kordon-Token header on POST -> 200, cross-port loopback Origin -> 403, Sec-Fetch-Site -> 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/l3/start", nil)
	req.Header.Set(tokenHeaderName, tok)
	req.Header.Set("X-Kordon-UI", "1")
	req.Header.Set("Origin", "http://127.0.0.1:3000")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-port loopback Origin, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/l3/start", nil)
	req.Header.Set(tokenHeaderName, tok)
	req.Header.Set("X-Kordon-UI", "1")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", rec.Code)
	}

	// 5. GET / without cookie -> 401 friendly Russian HTML
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/", nil))
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Kordon") {
		t.Fatalf("expected 401 HTML page on unauth /, got %d", rec.Code)
	}

	// 6. Fix #8: GET /?kordon_token=invalid without cookie -> 401 (never 200 OK)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/?kordon_token=invalid", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 HTML page on invalid kordon_token, got %d", rec.Code)
	}
}

func TestListenWithFallbackRejectsNonLoopbackAndPart1Handlers(t *testing.T) {
	if _, _, err := ListenWithFallback("0.0.0.0:10809"); err == nil {
		t.Fatalf("expected non-loopback bind rejected")
	}

	dir := t.TempDir()
	mgr := l3engine.NewManager(dir, filepath.Join(dir, "profile.json"))
	const tgSec = "abcdef0123456789abcdef0123456789"
	_, err := mgr.MutateProfile(func(p *l3engine.Profile) error {
		p.TGBridgeSecret = tgSec
		p.TGBridgeWorker = "my.workers.dev"
		return nil
	})
	if err != nil {
		t.Fatalf("seed MutateProfile: %v", err)
	}
	srv := &Server{
		Manager:     mgr,
		Synthesizer: l3engine.NewSynthesizer(mgr, nil),
	}

	// 1. handleProfile preserves server-managed TGBridgeSecret/Worker and rejects broad CIDR
	badBody := `{"youtube_strategy":"fake_ts_up","exclude_domains":["0.0.0.0/0"]}`
	rec := httptest.NewRecorder()
	srv.handleProfile(rec, httptest.NewRequest(http.MethodPost, "/api/l3/profile", strings.NewReader(badBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 0.0.0.0/0 in handleProfile, got %d: %s", rec.Code, rec.Body.String())
	}

	okBody := `{"youtube_strategy":"fake_ts_up","tg_bridge_secret":"wiped","tg_bridge_worker":"evil.com"}`
	rec = httptest.NewRecorder()
	srv.handleProfile(rec, httptest.NewRequest(http.MethodPost, "/api/l3/profile", strings.NewReader(okBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid handleProfile, got %d: %s", rec.Code, rec.Body.String())
	}
	gotProf := mgr.Profile()
	if gotProf.TGBridgeSecret != tgSec || gotProf.TGBridgeWorker != "my.workers.dev" {
		t.Fatalf("handleProfile overwrote server-managed TGBridge fields: %+v", gotProf)
	}

	// 2. Oversized JSON rejected via MaxBytesReader
	huge := `{"host":"` + strings.Repeat("a", maxJSONBodyBytes+1024) + `"}`
	rec = httptest.NewRecorder()
	srv.handleSiteDiagnose(rec, httptest.NewRequest(http.MethodPost, "/api/site/diagnose", strings.NewReader(huge)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized JSON body, got %d", rec.Code)
	}

	// 3. /api/update/check is POST-only (GET -> 405)
	rec = httptest.NewRecorder()
	srv.handleUpdateCheck(rec, httptest.NewRequest(http.MethodGet, "/api/update/check", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /api/update/check, got %d", rec.Code)
	}

	// 4. /api/status rejects POST (405)
	rec = httptest.NewRecorder()
	srv.handleStatus(rec, httptest.NewRequest(http.MethodPost, "/api/status", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /api/status, got %d", rec.Code)
	}

	// 5. /api/system/uninstall CAS returns 409 on second call
	rec = httptest.NewRecorder()
	srv.handleFullUninstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/uninstall", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for first uninstall, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.handleFullUninstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/uninstall", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate uninstall, got %d", rec.Code)
	}

	// 6. handleDiagnosticsReport tolerates nil Guard and redacts query token + secret
	rec = httptest.NewRecorder()
	srv.handleDiagnosticsReport(rec, httptest.NewRequest(http.MethodPost, "/api/diagnostics/report", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for diagnostics with nil Guard, got %d", rec.Code)
	}
	redacted := sanitizeReportText("http://127.0.0.1:10809/?KORDON_TOKEN=deadbeef0123 tg://proxy?secret=0123456789abcdef0123456789abcdef")
	if strings.Contains(redacted, "deadbeef0123") || strings.Contains(redacted, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("sanitizeReportText failed to redact secrets: %s", redacted)
	}

	// 7. handleOpenURL blocks tg://resolve (only tg://proxy allowed)
	rec = httptest.NewRecorder()
	srv.handleOpenURL(rec, httptest.NewRequest(http.MethodPost, "/api/open-url", strings.NewReader(`{"url":"tg://resolve?domain=foo"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for tg://resolve, got %d", rec.Code)
	}
}
