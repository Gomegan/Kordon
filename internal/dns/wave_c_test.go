package dns

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaveCLocalServerSecurityAndResilience(t *testing.T) {
	// 1. Atomic SetTCPBoostReady race freedom under -race
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(b bool) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				srv.SetTCPBoostReady(func() bool { return b })
			}
		}(i%2 == 0)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_, _ = srv.matchTCPBoost("discord-attachments-uploads-prd.storage.googleapis.com")
			}
		}()
	}
	wg.Wait()

	// 2. isLocalOnly blocks LAN / local / loopback reverse DNS from leaking upstream
	for _, h := range []string{"printer.local", "nas.lan", "corp.internal", "router.home.arpa", "singlelabel", "1.0.0.127.in-addr.arpa", "1.0.0.10.in-addr.arpa"} {
		if !isLocalOnly(h) {
			t.Errorf("isLocalOnly(%q) = false, want true", h)
		}
		q, err := encodeDNSQuery(h, TypeA)
		if err != nil {
			continue
		}
		resp, ok := srv.resolveWireQuery(context.Background(), q)
		if !ok || len(resp) < 12 || (resp[3]&0x0F) != 3 {
			t.Errorf("expected NXDOMAIN for local-only %q, got ok=%v rcode=%d", h, ok, func() byte {
				if len(resp) >= 12 {
					return resp[3] & 0x0F
				}
				return 255
			}())
		}
	}
	if isLocalOnly("example.com") || isLocalOnly("ya.ru") {
		t.Errorf("isLocalOnly falsely flagged public domain")
	}

	// 3. parseQuestion rejects QR=1, non-zero OPCODE, non-IN qclass, and '.' inside label
	qValid, err := encodeDNSQuery("example.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	qResp := append([]byte(nil), qValid...)
	qResp[2] |= 0x80 // QR=1
	if _, _, ok := parseQuestion(qResp); ok {
		t.Errorf("parseQuestion accepted QR=1 response")
	}
	qOp := append([]byte(nil), qValid...)
	qOp[2] |= 0x20 // OPCODE != 0
	if _, _, ok := parseQuestion(qOp); ok {
		t.Errorf("parseQuestion accepted non-zero OPCODE")
	}
	qClass := append([]byte(nil), qValid...)
	binary.BigEndian.PutUint16(qClass[len(qClass)-2:], 3) // CH instead of IN
	if _, _, ok := parseQuestion(qClass); ok {
		t.Errorf("parseQuestion accepted non-IN qclass")
	}
	qDot := make([]byte, 12+1+9+1+4)
	binary.BigEndian.PutUint16(qDot[4:6], 1)
	qDot[12] = 9
	copy(qDot[13:22], "a.b.c.com")
	qDot[22] = 0
	binary.BigEndian.PutUint16(qDot[23:25], TypeA)
	binary.BigEndian.PutUint16(qDot[25:27], classIN)
	if _, _, ok := parseQuestion(qDot); ok {
		t.Errorf("parseQuestion accepted label containing dot")
	}

	// 4. TC=1 truncation & non-caching of TC=1 replies
	bigResp := make([]byte, 700)
	copy(bigResp, qValid)
	bigResp[2] = 0x81
	bigResp[3] = 0x80
	trunc := buildTruncatedReply(bigResp, qValid)
	if trunc == nil || (trunc[2]&0x02) == 0 || (trunc[2]&0x80) == 0 {
		t.Fatalf("buildTruncatedReply did not set QR=1 and TC=1")
	}
	srv.putCachedTTL("tc.example.com", TypeA, trunc, false, 60)
	if _, hit := srv.getCached("tc.example.com", TypeA, 0x11, 0x22); hit {
		t.Errorf("putCachedTTL must not cache TC=1 truncated reply")
	}

	// 5. Loopback bind guard rejects 0.0.0.0
	if err := validateLoopbackListenAddr("0.0.0.0:53"); err == nil {
		t.Errorf("expected validateLoopbackListenAddr to reject 0.0.0.0:53")
	}
	if err := validateLoopbackListenAddr("127.0.0.1:53"); err != nil {
		t.Errorf("expected validateLoopbackListenAddr to accept 127.0.0.1:53, got %v", err)
	}

	// 6. Strict IP validation & probe HTTP status hygiene
	for _, bad := range []string{"0.0.0.0", "127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1"} {
		if !isSinkholedOrInvalidPublicIP(net.ParseIP(bad)) {
			t.Errorf("isSinkholedOrInvalidPublicIP(%s) = false, want true", bad)
		}
	}
	for _, code := range []int{404, 407, 421, 451, 500, 502} {
		if isHealthyProbeHTTPStatus(code) {
			t.Errorf("isHealthyProbeHTTPStatus(%d) = true, want false", code)
		}
	}
	if !isHealthyProbeHTTPStatus(200) || !isHealthyProbeHTTPStatus(302) {
		t.Errorf("expected 200 and 302 to be healthy probe statuses")
	}
	ruSorry := &http.Response{StatusCode: 200}
	if !isGoogleSorryOrRateLimited(ruSorry, []byte(strings.Repeat("x", 4096)+"необычный трафик")) {
		t.Errorf("expected Russian /sorry/ detection past 2 KiB")
	}

	// 7. Resolver CheckRedirect blocks redirects (SSRF defense)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target must never be contacted")
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redir.Close()
	res := NewResolver()
	if _, err := res.doDoHPost(context.Background(), redir.URL, qValid); err == nil {
		t.Errorf("expected DoH redirect to be rejected")
	}

	// 8. Cache FlushCache clears entries and coalesces OnCacheFlushed
	srv.putCachedTTL("flush.example.com", TypeA, buildSingleAResponse(qValid, net.ParseIP("93.184.216.34"), 120), false, 120)
	srv.FlushCache()
	if _, hit := srv.getCached("flush.example.com", TypeA, 1, 2); hit {
		t.Errorf("FlushCache did not clear entry")
	}

	// 9. Canceled context must preserve healthy AI pin
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru",
		ProxyIP:  "93.184.216.34",
	}, "", "")
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	srv.RefreshAIUpstream(cctx)
	if got := srv.ActiveAIStatus().ProxyIP; got != "93.184.216.34" {
		t.Errorf("canceled RefreshAIUpstream wiped healthy pin: got %q", got)
	}

	// 10. isDirectGoogleIP handles IPv6 safely without panicking
	if isDirectGoogleIP(net.ParseIP("2001:4860:4860::8888")) {
		t.Errorf("unexpected true for IPv6 address in isDirectGoogleIP")
	}

	// 11. Fix #2: useSystemOnly=true MUST still call system resolver even when DisableSystemFallback=true
	sysRes := NewResolver()
	sysRes.DisableSystemFallback.Store(true)
	if r, err := sysRes.Resolve(context.Background(), "localhost", true); err != nil || r == nil || r.Source != "system" {
		t.Errorf("expected explicit useSystemOnly=true to hit system resolver, got r=%+v err=%v", r, err)
	}

	// 12. Fix #5: DoH DNS-rebinding/sinkhole reply (127.0.0.1 / 169.254.169.254) must return SERVFAIL
	// and NEVER fall back to plaintext UDP ruUpstream.
	udpConn, uerr := net.ListenPacket("udp4", "127.0.0.1:0")
	if uerr != nil {
		t.Fatalf("ListenPacket: %v", uerr)
	}
	defer udpConn.Close()
	udpHit := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 512)
		_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, addr, err := udpConn.ReadFrom(buf); err == nil && n >= 12 {
			select {
			case udpHit <- struct{}{}:
			default:
			}
			_, _ = udpConn.WriteTo(buildSingleAResponse(buf[:n], net.ParseIP("127.0.0.1"), 60), addr)
		}
	}()
	rebindDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBuf [512]byte
		n, _ := r.Body.Read(reqBuf[:])
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("169.254.169.254"), 60))
	}))
	defer rebindDoH.Close()
	rebRes := NewResolver()
	rebRes.upstreams = []dohUpstream{{name: "mock-rebind", url: rebindDoH.URL}}
	rebSrv := NewLocalServer("127.0.0.1:0", rebRes)
	rebSrv.ruUpstream = udpConn.LocalAddr().String()
	qRebind, err := encodeDNSQuery("rebind.example.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery rebind: %v", err)
	}
	resp, ok := rebSrv.resolveWireQuery(context.Background(), qRebind)
	if !ok || len(resp) < 12 || (resp[3]&0x0F) != 2 {
		t.Fatalf("expected SERVFAIL (rcode=2) on DoH sinkhole/rebinding reply, got ok=%v len=%d rcode=%d", ok, len(resp), func() byte {
			if len(resp) >= 12 {
				return resp[3] & 0x0F
			}
			return 255
		}())
	}
	select {
	case <-udpHit:
		t.Fatalf("rejected DoH sinkhole reply fell back to plaintext UDP ruUpstream")
	default:
	}
}

func TestLocalServerSWRStaleServeAndBackgroundRefresh(t *testing.T) {
	var hits atomic.Int32
	mockDoH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBuf [512]byte
		n, _ := r.Body.Read(reqBuf[:])
		hits.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("1.2.3.4"), 120))
	}))
	defer mockDoH.Close()

	res := NewResolver()
	res.upstreams = []dohUpstream{{name: "mock-swr", url: mockDoH.URL}}
	srv := NewLocalServer("127.0.0.1:0", res)

	q, err := encodeDNSQuery("swr.example.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	oldIP := net.ParseIP("93.184.216.34")
	srv.putCachedTTL("swr.example.com", TypeA, buildSingleAResponse(q, oldIP, 120), false, 0)

	// Force entry into the stale window (expired 1s ago, staleUntil +4m).
	key := dnsCacheKey{qname: "swr.example.com", qtype: TypeA}
	srv.cacheMu.Lock()
	ent := srv.cache[key]
	if ent.staleUntil.IsZero() {
		srv.cacheMu.Unlock()
		t.Fatalf("expected non-AI NOERROR entry to have non-zero staleUntil")
	}
	ent.expiresAt = time.Now().Add(-time.Second)
	ent.staleUntil = time.Now().Add(4 * time.Minute)
	srv.cache[key] = ent
	srv.cacheMu.Unlock()

	start := time.Now()
	resp, ok := srv.resolveWireQuery(context.Background(), q)
	elapsed := time.Since(start)
	if !ok {
		t.Fatalf("expected stale SWR reply, got !ok")
	}
	if elapsed > 100*time.Millisecond {
		t.Fatalf("stale SWR reply took too long: %v", elapsed)
	}
	ips, _, derr := decodeDNSResponse(resp)
	if derr != nil || len(ips) != 1 || !ips[0].Equal(oldIP) {
		t.Fatalf("expected immediate stale IP %s, got ips=%v err=%v", oldIP, ips, derr)
	}
	if gotTTL := extractMinTTL(resp); gotTTL > dnsStaleReplyTTL {
		t.Fatalf("expected stale reply TTL clamped <= %d, got %d", dnsStaleReplyTTL, gotTTL)
	}

	// Poll until background SWR refreshes cache to 1.2.3.4.
	deadline := time.Now().Add(2 * time.Second)
	refreshed := false
	for time.Now().Before(deadline) {
		if fresh, hit := srv.getCached("swr.example.com", TypeA, q[0], q[1]); hit {
			if fips, _, err := decodeDNSResponse(fresh); err == nil && len(fips) == 1 && fips[0].Equal(net.ParseIP("1.2.3.4")) {
				refreshed = true
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !refreshed {
		t.Fatalf("background SWR did not update cache to 1.2.3.4 (hits=%d)", hits.Load())
	}

	// AI entries must NEVER get staleUntil (expired AI entry must return cacheMiss).
	qAI, err := encodeDNSQuery("ai.example.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery ai: %v", err)
	}
	srv.putCachedTTL("ai.example.com", TypeA, buildSingleAResponse(qAI, oldIP, 120), true, 0)
	aiKey := dnsCacheKey{qname: "ai.example.com", qtype: TypeA}
	srv.cacheMu.Lock()
	aiEnt := srv.cache[aiKey]
	if !aiEnt.staleUntil.IsZero() {
		srv.cacheMu.Unlock()
		t.Fatalf("AI entry must not set staleUntil")
	}
	aiEnt.expiresAt = time.Now().Add(-time.Second)
	srv.cache[aiKey] = aiEnt
	srv.cacheMu.Unlock()
	if _, st, _ := srv.getCachedSWR("ai.example.com", TypeA, qAI[0], qAI[1]); st != cacheMiss {
		t.Fatalf("expected cacheMiss for expired AI entry, got state=%d", st)
	}

	// FlushCache invalidates both fresh/stale entries and bumps cacheGen against stale SWR writes.
	oldGen := srv.cacheGen.Load()
	srv.FlushCache()
	if _, st, _ := srv.getCachedSWR("swr.example.com", TypeA, q[0], q[1]); st != cacheMiss {
		t.Fatalf("expected cacheMiss after FlushCache, got state=%d", st)
	}
	srv.putCachedTTLIfGen("stale-gen.example.com", TypeA, buildSingleAResponse(q, oldIP, 120), false, 0, oldGen)
	if _, hit := srv.getCached("stale-gen.example.com", TypeA, 0, 0); hit {
		t.Fatalf("putCachedTTLIfGen wrote with stale cacheGen after FlushCache")
	}

	// clampReplyTTL must clamp Answer RR TTL without modifying EDNS0 OPT (type 41) TTL/ext-rcode field.
	ans := buildSingleAResponse(q, oldIP, 300)
	optRR := []byte{
		0x00,       // root name
		0x00, 0x29, // TYPE = OPT (41)
		0x04, 0xd0, // UDP payload size 1232
		0x01, 0x00, 0x80, 0x00, // ext-rcode=1, ver=0, DO=1 (must stay untouched!)
		0x00, 0x00, // RDLEN = 0
	}
	withOPT := append(append([]byte(nil), ans...), optRR...)
	binary.BigEndian.PutUint16(withOPT[10:12], 1) // ARCOUNT = 1
	clampReplyTTL(withOPT, dnsStaleReplyTTL)
	if gotTTL := extractMinTTL(withOPT); gotTTL != dnsStaleReplyTTL {
		t.Fatalf("expected Answer TTL clamped to %d, got %d", dnsStaleReplyTTL, gotTTL)
	}
	gotOPTFlags := withOPT[len(withOPT)-6 : len(withOPT)-2]
	if gotOPTFlags[0] != 0x01 || gotOPTFlags[1] != 0x00 || gotOPTFlags[2] != 0x80 || gotOPTFlags[3] != 0x00 {
		t.Fatalf("clampReplyTTL mutated EDNS0 OPT TTL field: %x", gotOPTFlags)
	}
}

func TestLocalServerHedgedDoH(t *testing.T) {
	q, err := encodeDNSQuery("hedge.example.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	targetIP := net.ParseIP("93.184.216.34")

	// Case A: Fast primary -> zero requests sent to secondary upstream.
	t.Run("fast_primary_no_extra_traffic", func(t *testing.T) {
		var secHits atomic.Int32
		up0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], targetIP, 60))
		}))
		defer up0.Close()
		up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			secHits.Add(1)
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("1.1.1.1"), 60))
		}))
		defer up1.Close()

		res := NewResolver()
		res.upstreams = []dohUpstream{{name: "fast0", url: up0.URL}, {name: "sec1", url: up1.URL}}
		srv := NewLocalServer("127.0.0.1:0", res)
		srv.dohHedgeDelay = 60 * time.Millisecond

		resp, ok := srv.resolveWireQuery(context.Background(), q)
		if !ok {
			t.Fatalf("expected ok response from fast primary")
		}
		ips, _, derr := decodeDNSResponse(resp)
		if derr != nil || len(ips) != 1 || !ips[0].Equal(targetIP) {
			t.Fatalf("expected %s, got ips=%v err=%v", targetIP, ips, derr)
		}
		time.Sleep(30 * time.Millisecond)
		if secHits.Load() != 0 {
			t.Fatalf("expected 0 hedged requests to secondary when primary is fast, got %d", secHits.Load())
		}
	})

	// Case B: Slow primary -> hedged secondary rescues query quickly.
	t.Run("slow_primary_rescued_by_hedge", func(t *testing.T) {
		up0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(450 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("8.8.8.8"), 60))
		}))
		defer up0.Close()
		up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], targetIP, 60))
		}))
		defer up1.Close()

		res := NewResolver()
		res.upstreams = []dohUpstream{{name: "slow0", url: up0.URL}, {name: "fast1", url: up1.URL}}
		srv := NewLocalServer("127.0.0.1:0", res)
		srv.dohHedgeDelay = 40 * time.Millisecond

		start := time.Now()
		resp, ok := srv.resolveWireQuery(context.Background(), q)
		elapsed := time.Since(start)
		if !ok {
			t.Fatalf("expected ok response from hedged secondary")
		}
		if elapsed > 250*time.Millisecond {
			t.Fatalf("expected hedged rescue <250ms, took %v", elapsed)
		}
		ips, _, derr := decodeDNSResponse(resp)
		if derr != nil || len(ips) != 1 || !ips[0].Equal(targetIP) {
			t.Fatalf("expected %s, got ips=%v err=%v", targetIP, ips, derr)
		}
	})

	// Case C: Sinkhole rejection is preserved under hedging (SERVFAIL, no UDP fallback).
	t.Run("sinkhole_preserved_under_hedging", func(t *testing.T) {
		udpConn, uerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if uerr != nil {
			t.Fatalf("ListenPacket: %v", uerr)
		}
		defer udpConn.Close()
		udpHit := make(chan struct{}, 1)
		go func() {
			buf := make([]byte, 512)
			_ = udpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, addr, err := udpConn.ReadFrom(buf); err == nil && n >= 12 {
				select {
				case udpHit <- struct{}{}:
				default:
				}
				_, _ = udpConn.WriteTo(buildSingleAResponse(buf[:n], targetIP, 60), addr)
			}
		}()

		up0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			time.Sleep(150 * time.Millisecond)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("127.0.0.1"), 60))
		}))
		defer up0.Close()
		up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var reqBuf [512]byte
			n, _ := r.Body.Read(reqBuf[:])
			time.Sleep(5 * time.Millisecond)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(buildSingleAResponse(reqBuf[:n], net.ParseIP("169.254.169.254"), 60))
		}))
		defer up1.Close()

		res := NewResolver()
		res.upstreams = []dohUpstream{{name: "sink0", url: up0.URL}, {name: "sink1", url: up1.URL}}
		srv := NewLocalServer("127.0.0.1:0", res)
		srv.ruUpstream = udpConn.LocalAddr().String()
		srv.dohHedgeDelay = 40 * time.Millisecond

		resp, ok := srv.resolveWireQuery(context.Background(), q)
		if !ok || len(resp) < 12 || (resp[3]&0x0F) != 2 {
			t.Fatalf("expected SERVFAIL (rcode=2) under hedged sinkhole replies, got ok=%v rcode=%d", ok, func() byte {
				if len(resp) >= 12 {
					return resp[3] & 0x0F
				}
				return 255
			}())
		}
		select {
		case <-udpHit:
			t.Fatalf("hedged sinkhole rejection fell back to plaintext UDP ruUpstream")
		default:
		}
	})
}

func TestLocalServerParallelFastestSNISelection(t *testing.T) {
	// 1. AI: dead slot #0 hangs, slot #2 (120ms) beats slot #1 (450ms) within 80ms grace window.
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.sniGraceWindow = 80 * time.Millisecond
	cands := []aiUpstreamCandidate{
		{Name: "dead0", URL: "https://dead0.example/dns-query"},
		{Name: "slow1", URL: "https://slow1.example/dns-query"},
		{Name: "fast2", URL: "https://fast2.example/dns-query"},
	}
	srv.probeAIUpstreamHook = func(ctx context.Context, dohURL, host, path, avoidIP string, requireClaude bool) (string, int64, bool) {
		switch dohURL {
		case cands[0].URL:
			<-ctx.Done()
			return "", 0, false
		case cands[1].URL:
			time.Sleep(15 * time.Millisecond)
			return "203.0.113.1", 450, true
		case cands[2].URL:
			time.Sleep(25 * time.Millisecond)
			return "203.0.113.2", 120, true
		default:
			return "", 0, false
		}
	}
	start := time.Now()
	aiRes, aiOK := srv.pickFirstParallelAI(context.Background(), cands, "gemini.google.com", "/app", "", false)
	if !aiOK || aiRes.cand.Name != "fast2" || aiRes.ip != "203.0.113.2" {
		t.Fatalf("pickFirstParallelAI got ok=%v res=%+v, want fast2/203.0.113.2", aiOK, aiRes)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("pickFirstParallelAI stalled on dead slot #0: %v", time.Since(start))
	}

	// 2. Near-tie priority preservation & immediate exit when all probes finish.
	srvTie := NewLocalServer("127.0.0.1:0", NewResolver())
	srvTie.sniGraceWindow = 2 * time.Second
	tieCands := cands[:2]
	srvTie.probeAIUpstreamHook = func(ctx context.Context, dohURL, host, path, avoidIP string, requireClaude bool) (string, int64, bool) {
		if dohURL == tieCands[0].URL {
			time.Sleep(15 * time.Millisecond)
			return "203.0.113.10", 210, true
		}
		time.Sleep(5 * time.Millisecond)
		return "203.0.113.11", 200, true
	}
	start = time.Now()
	tieRes, tieOK := srvTie.pickFirstParallelAI(context.Background(), tieCands, "gemini.google.com", "/app", "", false)
	if !tieOK || tieRes.cand.Name != "dead0" || tieRes.ip != "203.0.113.10" {
		t.Fatalf("expected priority slot #0 to win near-tie (210 < 200+35), got ok=%v res=%+v", tieOK, tieRes)
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Fatalf("expected immediate return when all probes complete, waited %v", time.Since(start))
	}

	// 3. Twitch parallel fastest-healthy selection with dead slot #0.
	srvTW := NewLocalServer("127.0.0.1:0", NewResolver())
	srvTW.sniGraceWindow = 80 * time.Millisecond
	srvTW.probeTwitchDoHHook = func(ctx context.Context, dohURL string) (string, int64, string, bool) {
		switch dohURL {
		case twitchSmartDoHCandidates[0].URL:
			<-ctx.Done()
			return "", 0, "timeout", false
		case twitchSmartDoHCandidates[1].URL:
			time.Sleep(10 * time.Millisecond)
			return "198.51.100.1", 450, "", true
		case twitchSmartDoHCandidates[2].URL:
			time.Sleep(20 * time.Millisecond)
			return "198.51.100.2", 120, "", true
		default:
			return "", 0, "unknown", false
		}
	}
	start = time.Now()
	srvTW.RefreshTwitchUpstream(context.Background())
	if st := srvTW.ActiveTwitchStatus(); st.Provider != twitchSmartDoHCandidates[2].Name || st.ProxyIP != "198.51.100.2" {
		t.Fatalf("RefreshTwitchUpstream got %+v, want %s/198.51.100.2", st, twitchSmartDoHCandidates[2].Name)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("RefreshTwitchUpstream stalled on dead slot #0: %v", time.Since(start))
	}

	// 4. Spotify parallel fastest-healthy selection with dead slot #0.
	srvSP := NewLocalServer("127.0.0.1:0", NewResolver())
	srvSP.sniGraceWindow = 80 * time.Millisecond
	srvSP.probeSpotifyDoHHook = func(ctx context.Context, dohURL string) (string, int64, string, bool) {
		switch dohURL {
		case spotifySmartDoHCandidates[0].URL:
			<-ctx.Done()
			return "", 0, "timeout", false
		case spotifySmartDoHCandidates[1].URL:
			time.Sleep(10 * time.Millisecond)
			return "198.51.100.11", 450, "", true
		case spotifySmartDoHCandidates[2].URL:
			time.Sleep(20 * time.Millisecond)
			return "198.51.100.12", 120, "", true
		default:
			return "", 0, "unknown", false
		}
	}
	start = time.Now()
	srvSP.RefreshSpotifyUpstream(context.Background())
	if st := srvSP.ActiveSpotifyStatus(); st.Provider != spotifySmartDoHCandidates[2].Name || st.ProxyIP != "198.51.100.12" {
		t.Fatalf("RefreshSpotifyUpstream got %+v, want %s/198.51.100.12", st, spotifySmartDoHCandidates[2].Name)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("RefreshSpotifyUpstream stalled on dead slot #0: %v", time.Since(start))
	}
}
