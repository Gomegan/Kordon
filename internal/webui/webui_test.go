package webui

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
