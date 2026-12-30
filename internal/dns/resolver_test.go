package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEncodeAndDecodeARecord(t *testing.T) {
	q, err := encodeDNSQuery("www.youtube.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery failed: %v", err)
	}
	if len(q) < 12 {
		t.Fatalf("query too short: %d", len(q))
	}

	// Build a synthetic DNS response copying the question and adding an A record with pointer compression (0xC0 0x0C)
	var resp bytes.Buffer
	resp.Write(q)
	raw := resp.Bytes()
	binary.BigEndian.PutUint16(raw[6:8], 1) // ANCOUNT = 1

	var ans bytes.Buffer
	ans.Write(raw)
	ans.Write([]byte{0xC0, 0x0C})             // Name pointer to offset 12
	ans.Write([]byte{0x00, 0x01})             // Type A
	ans.Write([]byte{0x00, 0x01})             // Class IN
	ans.Write([]byte{0x00, 0x00, 0x00, 0x78}) // TTL = 120
	ans.Write([]byte{0x00, 0x04})             // RDLENGTH = 4
	ans.Write([]byte{142, 250, 185, 78})      // IP

	ips, ttl, err := decodeDNSResponse(ans.Bytes())
	if err != nil {
		t.Fatalf("decodeDNSResponse failed: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(142, 250, 185, 78)) {
		t.Fatalf("unexpected IPs: %v", ips)
	}
	if ttl != 120 {
		t.Fatalf("expected TTL 120, got %d", ttl)
	}
}

func TestDecodeHTTPSRecordECH(t *testing.T) {
	q, err := encodeDNSQuery("cloudflare.com", TypeHTTPS)
	if err != nil {
		t.Fatalf("encodeDNSQuery failed: %v", err)
	}
	raw := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(raw[6:8], 1) // ANCOUNT = 1

	fakeECH := []byte{0x00, 0x05, 0xFE, 0x0D, 0x01, 0x02, 0x03}
	var rdata bytes.Buffer
	rdata.Write([]byte{0x00, 0x01})       // SvcPriority = 1
	rdata.WriteByte(0x00)                 // TargetName = "."
	rdata.Write([]byte{0x00, 0x04})       // key = ipv4hint (4)
	rdata.Write([]byte{0x00, 0x04})       // len = 4
	rdata.Write([]byte{104, 16, 132, 229})
	rdata.Write([]byte{0x00, 0x05})       // key = ech (5)
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], uint16(len(fakeECH)))
	rdata.Write(b2[:])
	rdata.Write(fakeECH)

	var ans bytes.Buffer
	ans.Write(raw)
	ans.Write([]byte{0xC0, 0x0C})
	ans.Write([]byte{0x00, 0x41}) // Type HTTPS (65)
	ans.Write([]byte{0x00, 0x01}) // Class IN
	ans.Write([]byte{0x00, 0x00, 0x01, 0x2C})
	binary.BigEndian.PutUint16(b2[:], uint16(rdata.Len()))
	ans.Write(b2[:])
	ans.Write(rdata.Bytes())

	ips, ech, err := decodeHTTPSResponse(ans.Bytes())
	if err != nil {
		t.Fatalf("decodeHTTPSResponse failed: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.IPv4(104, 16, 132, 229)) {
		t.Fatalf("unexpected ipv4hint: %v", ips)
	}
	if !bytes.Equal(ech, fakeECH) {
		t.Fatalf("unexpected ECH config: got %x want %x", ech, fakeECH)
	}
}

func TestIsAIDomainCoversGeminiAndClaudeBackends(t *testing.T) {
	shouldMatch := []string{
		"gemini.google.com",
		"geminiweb-pa.clients6.google.com",
		"robinfrontend-pa.googleapis.com",
		"proactivebackend-pa.googleapis.com",
		"assistant-s3-pa.googleapis.com",
		"abc123.scf.usercontent.goog",
		"claude.ai",
		"platform.claude.com",
		"claude.site",
		"1ecc4ece-96d1-4a15-8780-25f9a60963a9.frame.claudeusercontent.com",
		"chatgpt.com",
		"sora.com",
		"auth.openai.com",
	}
	for _, h := range shouldMatch {
		if !isAIDomain(h) {
			t.Errorf("expected isAIDomain(%q) == true", h)
		}
	}
	shouldNotMatch := []string{
		"dns.malw.link",
		"www.google.com",
		"www.youtube.com",
		"discord.com",
		"vk.com",
	}
	for _, h := range shouldNotMatch {
		if isAIDomain(h) {
			t.Errorf("expected isAIDomain(%q) == false", h)
		}
	}
}

func TestLocalServerDNSCacheAndAIFlush(t *testing.T) {
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	q, err := encodeDNSQuery("gemini.google.com", TypeA)
	if err != nil {
		t.Fatalf("encode query: %v", err)
	}
	// Construct a NOERROR response with TTL=120
	resp := append([]byte(nil), q...)
	resp[2] = 0x81
	resp[3] = 0x80 // NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 1)
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 109, 120, 187, 249)

	srv.putCached("gemini.google.com", TypeA, resp, true)

	got, hit := srv.getCached("gemini.google.com", TypeA, 0xAB, 0xCD)
	if !hit {
		t.Fatalf("expected DNS cache hit")
	}
	if got[0] != 0xAB || got[1] != 0xCD {
		t.Fatalf("expected rewritten txID 0xABCD, got %x%x", got[0], got[1])
	}

	// Switching AIUnlock must flush AI cache entries immediately
	srv.SetAIUnlock(false)
	if _, stillHit := srv.getCached("gemini.google.com", TypeA, 0x11, 0x22); stillHit {
		t.Fatalf("expected AI DNS cache to be flushed after SetAIUnlock toggle")
	}

	// Fallback direct entries for Twitch/AI must be capped to 15s and flushed even if marked isAI=false
	srv.putCachedTTL("gql.twitch.tv", TypeA, resp, false, 15)
	srv.cacheMu.RLock()
	ent := srv.cache[dnsCacheKey{qname: "gql.twitch.tv", qtype: TypeA}]
	srv.cacheMu.RUnlock()
	if rem := time.Until(ent.expiresAt); rem <= 0 || rem > 16*time.Second {
		t.Fatalf("expected fallback Twitch TTL capped at <=15s, got %v", rem)
	}
	srv.flushAICache()
	if _, stillHit := srv.getCached("gql.twitch.tv", TypeA, 0x33, 0x44); stillHit {
		t.Fatalf("expected flushAICache to purge Twitch fallback entry even when isAI=false")
	}
}

func TestLocalServerTCPBoostInterceptAndToggle(t *testing.T) {
	const boostHost = "discord-attachments-uploads-prd.storage.googleapis.com"
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	ready := true
	srv.SetTCPBoostReady(func() bool { return ready })
	srv.SetTCPBoost("127.10.44.3", []string{boostHost})

	// TypeA must return 127.10.44.3 with TTL 30.
	qA, err := encodeDNSQuery(boostHost, TypeA)
	if err != nil {
		t.Fatalf("encode TypeA: %v", err)
	}
	qA[0], qA[1] = 0x12, 0x34
	respA, ok := srv.resolveWireQuery(context.Background(), qA)
	if !ok || len(respA) < 12 {
		t.Fatalf("expected TypeA response for TCPBoost host")
	}
	ips, ttl, perr := decodeDNSResponse(respA)
	if perr != nil || len(ips) != 1 || ips[0].String() != "127.10.44.3" || ttl != 30 {
		t.Fatalf("unexpected TCPBoost A answer: ips=%v ttl=%d err=%v", ips, ttl, perr)
	}

	// TypeAAAA and TypeHTTPS must return clean empty NOERROR.
	for _, qt := range []uint16{TypeAAAA, TypeHTTPS} {
		q, qerr := encodeDNSQuery(boostHost, qt)
		if qerr != nil {
			t.Fatalf("encode qtype %d: %v", qt, qerr)
		}
		resp, rok := srv.resolveWireQuery(context.Background(), q)
		if !rok || len(resp) < 12 {
			t.Fatalf("expected empty NOERROR for qtype %d", qt)
		}
		if rcode := resp[3] & 0x0F; rcode != 0 {
			t.Fatalf("qtype %d: expected rcode 0, got %d", qt, rcode)
		}
		if anCount := binary.BigEndian.Uint16(resp[6:8]); anCount != 0 {
			t.Fatalf("qtype %d: expected 0 answers, got %d", qt, anCount)
		}
	}

	// Non-allowlisted hosts must not match.
	for _, other := range []string{"discord.com", "storage.googleapis.com"} {
		if ip, matched := srv.matchTCPBoost(other); matched || ip != nil {
			t.Fatalf("expected non-allowlisted %q not to match TCPBoost, got (%v, %v)", other, ip, matched)
		}
	}

	// Runtime toggle off must disable matching immediately.
	ready = false
	if ip, matched := srv.matchTCPBoost(boostHost); matched || ip != nil {
		t.Fatalf("expected TCPBoostReady=false to disable matching, got (%v, %v)", ip, matched)
	}
}

func TestTwitchManifestDomainAndEmptyNOERROR(t *testing.T) {
	if !isTwitchManifestDomain("usher.ttvnw.net") || !isTwitchManifestDomain("gql.twitch.tv") {
		t.Fatalf("expected usher.ttvnw.net and gql.twitch.tv to match")
	}
	for _, direct := range []string{"www.twitch.tv", "video-weaver.arn03.hls.ttvnw.net", "video-edge-123.fra02.abs.hls.ttvnw.net", "static-cdn.jtvnw.net"} {
		if isTwitchManifestDomain(direct) {
			t.Fatalf("video/web domain %q must stay direct (not matched as manifest)", direct)
		}
	}

	q, err := encodeDNSQuery("usher.ttvnw.net", TypeHTTPS)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	q[0], q[1] = 0x55, 0xAA
	empty := buildEmptyNOERROR(q)
	if len(empty) != len(q) {
		t.Fatalf("unexpected empty NOERROR len: got %d want %d", len(empty), len(q))
	}
	if empty[0] != 0x55 || empty[1] != 0xAA || empty[2] != 0x81 || empty[3] != 0x80 {
		t.Fatalf("unexpected DNS header bytes: %x", empty[:4])
	}
	if an := binary.BigEndian.Uint16(empty[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0, got %d", an)
	}
}

func TestBuildSingleAResponseAndTCP53Server(t *testing.T) {
	q, err := encodeDNSQuery("claude.ai", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	q[0], q[1] = 0x12, 0x34

	pinned := net.IPv4(109, 120, 187, 249)
	resp := buildSingleAResponse(q, pinned, 120)
	if resp == nil {
		t.Fatalf("buildSingleAResponse returned nil")
	}
	if resp[0] != 0x12 || resp[1] != 0x34 {
		t.Fatalf("txID mismatch: %x", resp[:2])
	}
	ips, ttl, err := decodeDNSResponse(resp)
	if err != nil {
		t.Fatalf("decodeDNSResponse: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(pinned) || ttl != 120 {
		t.Fatalf("unexpected decoded answer: ips=%v ttl=%d", ips, ttl)
	}

	// Verify live TCP-53 2-byte length-prefixed framing against LocalServer using cached entry
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.putCached("cached.example.com", TypeA, func() []byte {
		cq, _ := encodeDNSQuery("cached.example.com", TypeA)
		return buildSingleAResponse(cq, net.IPv4(1, 2, 3, 4), 90)
	}(), false)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.serveTCPListener(ctx, ln)

	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp53: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	tcpQ, _ := encodeDNSQuery("cached.example.com", TypeA)
	tcpQ[0], tcpQ[1] = 0xAB, 0xCD
	var lbuf [2]byte
	binary.BigEndian.PutUint16(lbuf[:], uint16(len(tcpQ)))
	_, _ = conn.Write(lbuf[:])
	_, _ = conn.Write(tcpQ)

	if _, err := io.ReadFull(conn, lbuf[:]); err != nil {
		t.Fatalf("read tcp53 len: %v", err)
	}
	rLen := int(binary.BigEndian.Uint16(lbuf[:]))
	got := make([]byte, rLen)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tcp53 body: %v", err)
	}
	if got[0] != 0xAB || got[1] != 0xCD {
		t.Fatalf("tcp53 txID mismatch: %x", got[:2])
	}
	gIPs, _, err := decodeDNSResponse(got)
	if err != nil || len(gIPs) != 1 || !gIPs[0].Equal(net.IPv4(1, 2, 3, 4)) {
		t.Fatalf("unexpected tcp53 answer: ips=%v err=%v", gIPs, err)
	}
}

func TestSanitizeHTTPSResponseAndIPv6Guard(t *testing.T) {
	// Construct a real RFC 9460 Type 65 HTTPS reply with compression pointer 0xC00C,
	// alpn=h3,h2, ipv4hint=104.16.132.229, ech=<48 bytes>, ipv6hint=2606:4700::1,
	// a second compressed Answer RR (TypeA), and an EDNS0 OPT record in Additional.
	q, err := encodeDNSQuery("example.com", TypeHTTPS)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	q[0], q[1] = 0x77, 0x88
	q[2], q[3] = 0x81, 0x80 // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(q[6:8], 2)   // ANCOUNT = 2
	binary.BigEndian.PutUint16(q[8:10], 0)  // NSCOUNT = 0
	binary.BigEndian.PutUint16(q[10:12], 1) // ARCOUNT = 1 (EDNS0 OPT)

	var rdata []byte
	rdata = append(rdata, 0x00, 0x01, 0x00) // priority=1, target="."
	// key=1 (alpn): "\x02h3\x02h2"
	alpnVal := []byte{2, 'h', '3', 2, 'h', '2'}
	rdata = append(rdata, 0x00, 0x01, 0x00, byte(len(alpnVal)))
	rdata = append(rdata, alpnVal...)
	// key=4 (ipv4hint): 104.16.132.229
	rdata = append(rdata, 0x00, 0x04, 0x00, 0x04, 104, 16, 132, 229)
	// key=5 (ech): 48 bytes
	echVal := make([]byte, 48)
	for i := range echVal {
		echVal[i] = byte(i + 1)
	}
	rdata = append(rdata, 0x00, 0x05, 0x00, byte(len(echVal)))
	rdata = append(rdata, echVal...)
	// key=6 (ipv6hint): 2606:4700::1
	v6 := net.ParseIP("2606:4700::1").To16()
	rdata = append(rdata, 0x00, 0x06, 0x00, 0x10)
	rdata = append(rdata, v6...)

	msg := append([]byte(nil), q...)
	// Answer 1: compressed owner 0xC00C, TypeHTTPS, IN, TTL=300
	msg = append(msg, 0xC0, 0x0C, 0x00, byte(TypeHTTPS), 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, byte(len(rdata)>>8), byte(len(rdata)))
	msg = append(msg, rdata...)
	// Answer 2: compressed owner 0xC00C, TypeA, IN, TTL=60, 1.2.3.4
	msg = append(msg, 0xC0, 0x0C, 0x00, byte(TypeA), 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4)
	// Additional: EDNS0 OPT (root name 0x00, type 41, UDP 1232, TTL=0, rdlen=0)
	msg = append(msg, 0x00, 0x00, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)

	// 1. stripECH=true, stripH3=false -> ECH gone, alpn keeps h3+h2, ipv4hint & A & OPT preserved
	sanECH, changed := SanitizeHTTPSResponse(msg, true, false)
	if !changed {
		t.Fatalf("expected SanitizeHTTPSResponse(stripECH=true) to modify packet")
	}
	hints, echAfter, derr := decodeHTTPSResponse(sanECH)
	if derr != nil {
		t.Fatalf("decodeHTTPSResponse(sanECH): %v", derr)
	}
	if len(echAfter) != 0 {
		t.Fatalf("expected ECH removed, got %d bytes", len(echAfter))
	}
	if len(hints) != 1 || !hints[0].Equal(net.IPv4(104, 16, 132, 229)) {
		t.Fatalf("expected ipv4hint preserved, got %v", hints)
	}
	ips, _, aerr := decodeDNSResponse(sanECH)
	if aerr != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(1, 2, 3, 4)) {
		t.Fatalf("expected compressed second RR (TypeA 1.2.3.4) intact, got ips=%v err=%v", ips, aerr)
	}
	if ar := binary.BigEndian.Uint16(sanECH[10:12]); ar != 1 {
		t.Fatalf("expected EDNS0 OPT preserved (ARCOUNT=1), got %d", ar)
	}

	// Running again with stripECH=true, stripH3=false must be a no-op
	if _, changed2 := SanitizeHTTPSResponse(sanECH, true, false); changed2 {
		t.Fatalf("expected second SanitizeHTTPSResponse(stripECH=true, stripH3=false) to be no-op")
	}

	// 2. stripECH=true, stripH3=true -> both ECH and h3 removed, h2 stays!
	sanBoth, changedBoth := SanitizeHTTPSResponse(msg, true, true)
	if !changedBoth {
		t.Fatalf("expected stripECH+stripH3 to modify packet")
	}
	if _, echB, _ := decodeHTTPSResponse(sanBoth); len(echB) != 0 {
		t.Fatalf("expected ECH removed in sanBoth")
	}
	if bytes.Contains(sanBoth, []byte{2, 'h', '3'}) || !bytes.Contains(sanBoth, []byte{2, 'h', '2'}) {
		t.Fatalf("expected h3 stripped and h2 retained in sanBoth")
	}

	// 3. Test QUIC drop domain matching + IPv6-Guard foreign AAAA suppression
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.SetQUICDropDomains([]string{"instagram.com", "x.com"})
	if !srv.isQUICDropDomain("www.instagram.com") || !srv.isQUICDropDomain("x.com") || srv.isQUICDropDomain("notx.com") {
		t.Fatalf("unexpected isQUICDropDomain matching behavior")
	}
	srv.ipv6SuppressForeign.Store(true)
	qAAAAForeign, _ := encodeDNSQuery("discord.com", TypeAAAA)
	qAAAAForeign[0], qAAAAForeign[1] = 0x22, 0x33
	if resp, ok := srv.resolveWireQuery(context.Background(), qAAAAForeign); !ok || binary.BigEndian.Uint16(resp[6:8]) != 0 || resp[0] != 0x22 {
		t.Fatalf("expected foreign AAAA suppressed with empty NOERROR while IPv6-Guard active (ok=%v)", ok)
	}
	// Verify SetAntiDropECH(false) flushes cache and stops foreign AAAA suppression
	srv.SetAntiDropECH(false)
	srv.putCached("example.com", TypeHTTPS, sanECH, false)
	srv.SetAntiDropECH(true)
	if _, hit := srv.getCached("example.com", TypeHTTPS, 1, 2); hit {
		t.Fatalf("expected cache flushed when SetAntiDropECH toggled")
	}
}

func TestMetaNoECSUpstreamsAvoidBlackholedRUIPs(t *testing.T) {
	r := NewResolver()
	for _, host := range []string{"www.instagram.com", "static.cdninstagram.com", "scontent.cdninstagram.com", "www.facebook.com", "www.threads.net", "fb.com"} {
		if !isMetaDomain(host) {
			t.Errorf("expected isMetaDomain(%q)=true", host)
		}
		ups := r.upstreamsForHost(host)
		if len(ups) < 5 || ups[0].url != "https://76.76.2.11/p0" || ups[1].url != "https://1.1.1.1/dns-query" || ups[2].url != "https://1.0.0.1/dns-query" || ups[3].url != "https://9.9.9.9/dns-query" || ups[4].url != "https://8.8.8.8/dns-query" {
			t.Errorf("unexpected Meta upstreams for %q: %+v", host, ups)
		}
	}
	for _, host := range []string{"www.youtube.com", "account-public-service-prod.ol.epicgames.com", "discord.com", "notinstagram.com"} {
		if isMetaDomain(host) {
			t.Errorf("expected isMetaDomain(%q)=false", host)
		}
		ups := r.upstreamsForHost(host)
		if len(ups) == 0 || ups[0].url != "https://8.8.8.8/dns-query" {
			t.Errorf("expected Google ECS first for non-Meta %q, got %+v", host, ups)
		}
	}

	// Verify blackholed Meta IP detection (31.13.0.0/16 & 157.240.205.0/24) vs reachable POPs (57.144.x, 157.240.0.x)
	for _, bad := range []string{"31.13.72.174", "31.13.64.52", "157.240.205.174", "157.240.205.63"} {
		if !isBlackholedMetaIP(net.ParseIP(bad)) {
			t.Errorf("expected isBlackholedMetaIP(%s)=true", bad)
		}
	}
	for _, good := range []string{"57.144.222.34", "57.145.22.34", "157.240.0.174", "157.240.225.35"} {
		if isBlackholedMetaIP(net.ParseIP(good)) {
			t.Errorf("expected isBlackholedMetaIP(%s)=false", good)
		}
	}
	if !allBlackholedMetaIPs([]net.IP{net.ParseIP("157.240.205.174"), net.ParseIP("31.13.72.174")}) {
		t.Errorf("expected allBlackholedMetaIPs=true when all IPs are blackholed")
	}
	if allBlackholedMetaIPs([]net.IP{net.ParseIP("157.240.205.174"), net.ParseIP("57.144.222.34")}) {
		t.Errorf("expected allBlackholedMetaIPs=false when a clean IP is present")
	}
}

func TestGoogleSorryDetectionAndGeminiSplitPinning(t *testing.T) {
	// 1. /sorry/ redirect (302) must be rejected
	r302Sorry := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": {"https://www.google.com/sorry/index?continue=https://gemini.google.com/app&q=abc"}},
	}
	if !isGoogleSorryOrRateLimited(r302Sorry, nil) {
		t.Fatalf("expected 302 /sorry/index redirect to be detected as rate-limited")
	}
	// 2. HTTP 429 must be rejected
	if !isGoogleSorryOrRateLimited(&http.Response{StatusCode: http.StatusTooManyRequests}, nil) {
		t.Fatalf("expected HTTP 429 to be detected as rate-limited")
	}
	// 3. Body containing unusual traffic warning must be rejected
	if !isGoogleSorryOrRateLimited(&http.Response{StatusCode: http.StatusOK}, []byte("Our systems have detected unusual traffic from your computer network.")) {
		t.Fatalf("expected unusual traffic body to be detected")
	}
	// 4. Normal 200 OK and normal accounts.google.com 302 must be accepted
	if isGoogleSorryOrRateLimited(&http.Response{StatusCode: http.StatusOK}, []byte("<html>Gemini</html>")) {
		t.Fatalf("normal 200 OK must not be flagged as /sorry/")
	}
	r302Auth := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": {"https://accounts.google.com/ServiceLogin"}},
	}
	if isGoogleSorryOrRateLimited(r302Auth, nil) {
		t.Fatalf("normal accounts.google.com 302 must not be flagged as /sorry/")
	}

	// 5. Verify split-proxy pinning routes Gemini chat hosts -> geminiProxyIP and keeps claude.ai on aiStatus.ProxyIP
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru + xbox-dns.ru",
		ProxyIP:  "109.120.187.249",
	}, "188.68.214.151", "xbox-dns.ru")

	for _, host := range []string{"gemini.google.com", "geminiweb-pa.clients6.google.com"} {
		q, _ := encodeDNSQuery(host, TypeA)
		q[0], q[1] = 0x44, 0x55
		resp, ok := srv.resolveWireQuery(context.Background(), q)
		if !ok {
			t.Fatalf("expected split-pinned response for %s", host)
		}
		ips, _, err := decodeDNSResponse(resp)
		if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(188, 68, 214, 151)) {
			t.Fatalf("expected %s -> 188.68.214.151, got ips=%v err=%v", host, ips, err)
		}
		// TypeHTTPS for split-pinned Gemini must return empty NOERROR
		qH, _ := encodeDNSQuery(host, TypeHTTPS)
		if hResp, hOK := srv.resolveWireQuery(context.Background(), qH); !hOK || binary.BigEndian.Uint16(hResp[6:8]) != 0 {
			t.Fatalf("expected empty NOERROR for %s HTTPS RR", host)
		}
	}

	// Verify candidate reordering rotates away from active provider
	reordered := reorderAICandidates(aiSmartDoHCandidates, "magicdns.ru + xbox-dns.ru")
	if len(reordered) != len(aiSmartDoHCandidates) || reordered[0].Name == "magicdns.ru" || reordered[len(reordered)-1].Name != "magicdns.ru" {
		t.Fatalf("unexpected candidate reorder: %+v", reordered)
	}
	// Verify claude.ai is NOT treated as a Gemini chat domain
	if isGeminiChatDomain("claude.ai") || isGeminiChatDomain("chatgpt.com") {
		t.Fatalf("claude.ai/chatgpt.com must not match isGeminiChatDomain")
	}
	// Verify 0.0.0.0 guard helper and split label preservation on non-empty main+gemini
	if !srv.aiStatus.Checked || srv.aiStatus.ProxyIP != "109.120.187.249" {
		t.Fatalf("expected main AI proxy IP preserved at 109.120.187.249, got %+v", srv.aiStatus)
	}
}

func TestGeminiAutoFailoverOnMagicDNSTimeout(t *testing.T) {
	// Scenario 1: Unified magicdns.ru (109.120.187.249) times out on Gemini while ChatGPT still works.
	// RefreshAIUpstreamPeriodic must immediately split-pin ONLY Gemini to a clean node without breaking Claude/ChatGPT.
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru",
		ProxyIP:  "109.120.187.249",
		PingMs:   500,
	}, "", "")

	srv.probeDirectAIHook = func(ctx context.Context, ipStr, host, path string) (int64, bool) {
		if ipStr == "109.120.187.249" && host == "gemini.google.com" {
			return 0, false // simulate magicdns.ru timeout on Gemini
		}
		if ipStr == "109.120.187.249" {
			return 260, true // Claude & ChatGPT remain healthy
		}
		if ipStr == "188.68.214.141" && host == "gemini.google.com" {
			return 420, true // xbox-dns.ru clean for Gemini
		}
		return 0, false
	}
	var avoidedIP string
	srv.findGeminiHook = func(ctx context.Context, avoidIP string) (string, string, int64, bool) {
		avoidedIP = avoidIP
		return "xbox-dns.ru", "188.68.214.141", 420, true
	}

	srv.RefreshAIUpstreamPeriodic(context.Background())

	if avoidedIP != "109.120.187.249" {
		t.Fatalf("expected findCleanGeminiProxy to avoid broken IP 109.120.187.249, got %q", avoidedIP)
	}
	if srv.geminiProxyIP != "188.68.214.141" {
		t.Fatalf("expected Gemini split-pinned to 188.68.214.141, got %q", srv.geminiProxyIP)
	}
	if srv.aiStatus.ProxyIP != "109.120.187.249" || srv.aiStatus.Provider != "magicdns.ru + xbox-dns.ru" {
		t.Fatalf("expected Claude/ChatGPT preserved on 109.120.187.249 with split label, got %+v", srv.aiStatus)
	}

	// Scenario 2: Degraded "magicdns.ru (ChatGPT)" mode (previously missed Gemini on startup)
	// must be detected as degraded and auto-recovered by RefreshAIUpstreamPeriodic.
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru (ChatGPT)",
		ProxyIP:  "109.120.187.249",
	}, "", "")
	if !srv.isAIDegraded() {
		t.Fatalf("expected magicdns.ru (ChatGPT) without geminiProxyIP to report isAIDegraded()=true")
	}
	srv.RefreshAIUpstreamPeriodic(context.Background())
	if srv.isAIDegraded() || srv.geminiProxyIP != "188.68.214.141" {
		t.Fatalf("expected RefreshAIUpstreamPeriodic to recover degraded Gemini, got gem=%q provider=%q", srv.geminiProxyIP, srv.aiStatus.Provider)
	}

	// Scenario 3: CheckAIServices auto-heals Gemini on the spot when it times out on magicdns.ru.
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru (ChatGPT)",
		ProxyIP:  "109.120.187.249",
	}, "", "")
	checks := srv.CheckAIServices(context.Background())
	if len(checks) != 3 {
		t.Fatalf("expected 3 AI service checks, got %d", len(checks))
	}
	if !checks[0].OK || checks[0].ProxyIP != "188.68.214.141" {
		t.Fatalf("expected CheckAIServices to auto-heal Gemini to 188.68.214.141, got %+v", checks[0])
	}
	if !checks[1].OK || !checks[2].OK || checks[1].ProxyIP != "109.120.187.249" {
		t.Fatalf("expected Claude & ChatGPT to stay healthy on 109.120.187.249, got %+v %+v", checks[1], checks[2])
	}
}

func TestLiveGeminiHealOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_AI_TEST") != "1" {
		t.Skip("set KORDON_LIVE_AI_TEST=1 to run live Gemini failover probe")
	}
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.setActiveAI("https://dns.magicdns.ru/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "magicdns.ru (ChatGPT)",
		ProxyIP:  "109.120.187.249",
	}, "", "")
	started := time.Now()
	ok := srv.healGeminiUpstream(context.Background(), "109.120.187.249")
	if !ok {
		t.Fatalf("live healGeminiUpstream failed to find a clean Gemini proxy")
	}
	t.Logf("LIVE GEMINI HEAL in %v: provider=%q main=%s gem=%s ping=%dms",
		time.Since(started).Round(time.Millisecond), srv.aiStatus.Provider, srv.aiStatus.ProxyIP, srv.geminiProxyIP, srv.aiStatus.PingMs)
}

func TestTwitchPinnedRAMFastPath(t *testing.T) {
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.twitchMu.Lock()
	srv.twitchActiveURL = "https://unreachable.invalid/dns-query"
	srv.twitchStatus = AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "xbox-dns.ru",
		ProxyIP:  "87.228.47.197",
		PingMs:   120,
	}
	srv.twitchMu.Unlock()

	for _, host := range []string{"gql.twitch.tv", "usher.ttvnw.net"} {
		qA, err := encodeDNSQuery(host, TypeA)
		if err != nil {
			t.Fatalf("encode %s: %v", host, err)
		}
		qA[0], qA[1] = 0x55, 0x66
		started := time.Now()
		resp, ok := srv.resolveWireQuery(context.Background(), qA)
		if !ok {
			t.Fatalf("expected RAM fast-path for %s to succeed even with unreachable DoH URL", host)
		}
		if elapsed := time.Since(started); elapsed > 50*time.Millisecond {
			t.Fatalf("expected instant RAM fast-path (<50ms) for %s, took %v", host, elapsed)
		}
		ips, _, err := decodeDNSResponse(resp)
		if err != nil || len(ips) != 1 || ips[0].String() != "87.228.47.197" {
			t.Fatalf("unexpected pinned IP for %s: ips=%v err=%v", host, ips, err)
		}
	}

	// Verify Twitch GQL probe strictly uses HTTP POST with Client-Id & JSON body (Twitch tarpits GET /gql)
	req, err := buildTwitchGQLProbeRequest(context.Background())
	if err != nil {
		t.Fatalf("buildTwitchGQLProbeRequest: %v", err)
	}
	if req.Method != http.MethodPost || req.Header.Get("Client-Id") == "" || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected Twitch GQL probe request: method=%s headers=%v", req.Method, req.Header)
	}
}

func TestLiveTwitchProxyProbeOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_TWITCH_TEST") != "1" {
		t.Skip("set KORDON_LIVE_TWITCH_TEST=1 to run live Twitch SNI-proxy verification")
	}
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	ip, latMs, reason, ok := srv.probeTwitchUpstream(context.Background(), "https://xbox-dns.ru/dns-query")
	if !ok {
		t.Fatalf("live xbox-dns.ru Twitch probe failed: %s", reason)
	}
	t.Logf("LIVE TWITCH PROBE OK: xbox-dns.ru -> %s (%d ms)", ip, latMs)
}

func TestGoogleVideoClusterSafetyGuardAndNXDOMAIN(t *testing.T) {
	valid := map[string]string{
		"rr1---sn-gvnuxaxjvh-c35e.googlevideo.com":  "sn-gvnuxaxjvh-c35e",
		"RR14---SN-AB12CD.GOOGLEVIDEO.COM.":         "sn-ab12cd",
		"rr2---sn-4g5e6n7s.googlevideo.com":         "sn-4g5e6n7s",
	}
	for host, wantCluster := range valid {
		if !IsGoogleVideoNodeHost(host) {
			t.Errorf("expected IsGoogleVideoNodeHost(%q) = true", host)
		}
		if got := GoogleVideoClusterPrefix(host); got != wantCluster {
			t.Errorf("GoogleVideoClusterPrefix(%q) = %q, want %q", host, got, wantCluster)
		}
	}

	invalid := []string{
		"googlevideo.com",
		"redirector.googlevideo.com",
		"www.youtube.com",
		"rr---sn-abc.googlevideo.com",
		"rr1---sn-.googlevideo.com",
		"rr1---sn-bad_char.googlevideo.com",
		"evil-rr1---sn-abc.googlevideo.com",
		"rr1---sn-abc.googlevideo.com.evil.org",
		"r1---sn-abc.googlevideo.com",
	}
	for _, host := range invalid {
		if IsGoogleVideoNodeHost(host) {
			t.Errorf("expected IsGoogleVideoNodeHost(%q) = false", host)
		}
		if got := GoogleVideoClusterPrefix(host); got != "" {
			t.Errorf("expected empty cluster for %q, got %q", host, got)
		}
	}

	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	// Attempt to sneak invalid apex/bad strings into SetBlockedYTClusters -> strictly ignored
	srv.SetBlockedYTClusters([]string{"googlevideo.com", "youtube.com", "sn-slow123", "rr5---sn-dead456.googlevideo.com"})
	gotBlocked := srv.BlockedYTClusters()
	if len(gotBlocked) != 2 || gotBlocked[0] != "sn-dead456" || gotBlocked[1] != "sn-slow123" {
		t.Fatalf("unexpected BlockedYTClusters: %v", gotBlocked)
	}

	// Blocked cluster node MUST return RFC 1035 NXDOMAIN (RCODE=3) immediately in RAM
	qSlow, err := encodeDNSQuery("rr9---sn-slow123.googlevideo.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	qSlow[0], qSlow[1] = 0x12, 0x34
	resp, ok := srv.resolveWireQuery(context.Background(), qSlow)
	if !ok || len(resp) < 12 {
		t.Fatalf("expected NXDOMAIN response for blocked GGC node")
	}
	if resp[0] != 0x12 || resp[1] != 0x34 {
		t.Fatalf("txID mismatch: %x", resp[:2])
	}
	if rcode := resp[3] & 0x0F; rcode != 3 {
		t.Fatalf("expected RCODE=3 (NXDOMAIN), got %d", rcode)
	}
	if ancount := binary.BigEndian.Uint16(resp[6:8]); ancount != 0 {
		t.Fatalf("expected ANCOUNT=0 for NXDOMAIN, got %d", ancount)
	}

	// Unblocked cluster and apex must NOT match isBlockedYTClusterHost
	if srv.isBlockedYTClusterHost("rr1---sn-fast999.googlevideo.com") {
		t.Errorf("fast cluster must not be blocked")
	}
	if srv.isBlockedYTClusterHost("redirector.googlevideo.com") || srv.isBlockedYTClusterHost("googlevideo.com") {
		t.Errorf("apex/redirector must never be blocked")
	}

	// Clearing removes all blocks cleanly
	srv.SetBlockedYTClusters(nil)
	if len(srv.BlockedYTClusters()) != 0 || srv.isBlockedYTClusterHost("rr9---sn-slow123.googlevideo.com") {
		t.Errorf("clearing BlockedYTClusters failed")
	}
}

func TestDNSRegressionNilReceiverGeminiOnlyAndStripH3(t *testing.T) {
	// 1. Nil receiver guard on CheckAIServices
	var nilSrv *LocalServer
	if res := nilSrv.CheckAIServices(context.Background()); res != nil {
		t.Fatalf("expected nil result for nil LocalServer.CheckAIServices, got %+v", res)
	}

	// 2. Gemini-only state must NOT overwrite main ProxyIP and MUST report isAIDegraded()==true so Claude/ChatGPT recover
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	srv.findGeminiHook = func(ctx context.Context, avoidIP string) (string, string, int64, bool) {
		return "xbox-dns.ru", "188.68.214.141", 320, true
	}
	srv.setActiveAI("", AIProviderStatus{Enabled: true, Checked: true}, "", "")
	if ok := srv.healGeminiUpstream(context.Background(), ""); !ok {
		t.Fatalf("expected healGeminiUpstream to succeed")
	}
	if srv.aiStatus.ProxyIP != "" {
		t.Fatalf("expected internal main ProxyIP to remain empty in Gemini-only mode, got %q", srv.aiStatus.ProxyIP)
	}
	if disp := srv.ActiveAIStatus(); disp.ProxyIP != "188.68.214.141" {
		t.Fatalf("expected ActiveAIStatus display copy to expose geminiProxyIP, got %+v", disp)
	}
	if !srv.isAIDegraded() {
		t.Fatalf("expected Gemini-only state to report isAIDegraded()=true")
	}

	// 3. Expanded isGeminiChatDomain coverage
	for _, host := range []string{"aistudio.google.com", "notebooklm.google.com", "generativelanguage.googleapis.com", "flow.google.com"} {
		if !isGeminiChatDomain(host) {
			t.Errorf("expected isGeminiChatDomain(%q)=true", host)
		}
	}

	// 4. stripH3 must still be active when antiDropECH is disabled
	srv.SetAntiDropECH(false)
	srv.SetQUICDropDomains([]string{"instagram.com"})
	if !srv.isQUICDropDomain("www.instagram.com") {
		t.Fatalf("expected instagram.com to match QUIC-drop list")
	}
	qH, _ := encodeDNSQuery("www.instagram.com", TypeHTTPS)
	qH[2], qH[3] = 0x81, 0x80
	binary.BigEndian.PutUint16(qH[6:8], 1)
	alpnVal := []byte{2, 'h', '3', 2, 'h', '2'}
	rdata := append([]byte{0x00, 0x01, 0x00, 0x00, 0x01, 0x00, byte(len(alpnVal))}, alpnVal...)
	msg := append([]byte(nil), qH...)
	msg = append(msg, 0xC0, 0x0C, 0x00, byte(TypeHTTPS), 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, byte(len(rdata)))
	msg = append(msg, rdata...)
	san, changed := SanitizeHTTPSResponse(msg, false, true)
	if !changed || bytes.Contains(san, []byte{2, 'h', '3'}) || !bytes.Contains(san, []byte{2, 'h', '2'}) {
		t.Fatalf("expected stripH3-only sanitization to remove h3 and retain h2")
	}
}

func TestResolverCacheAndBadIPsBounded(t *testing.T) {
	r := NewResolver()
	ip := net.IPv4(203, 0, 113, 1)

	// Fill badIPs beyond maxResolverBadIPs and verify bounded pruning (expired entries evicted first).
	r.mu.Lock()
	r.badIPs["expired.example|1.1.1.1"] = time.Now().Add(-time.Minute)
	for i := 0; i < maxResolverBadIPs-1; i++ {
		r.badIPs["live"+strconv.Itoa(i)+".example|2.2.2.2"] = time.Now().Add(time.Minute)
	}
	r.mu.Unlock()

	r.MarkIPFailed("trigger.example", ip)

	r.mu.RLock()
	badLen := len(r.badIPs)
	_, expiredStillPresent := r.badIPs["expired.example|1.1.1.1"]
	r.mu.RUnlock()
	if badLen > maxResolverBadIPs {
		t.Fatalf("expected badIPs bounded <= %d, got %d", maxResolverBadIPs, badLen)
	}
	if expiredStillPresent {
		t.Fatalf("expected expired badIPs entry to be pruned before live entries")
	}

	// Fill Resolver.cache with expired + live entries and verify Resolve prunes expired entries cleanly.
	r.mu.Lock()
	r.cache["expired.cache"] = &ResolveResult{IPs: []net.IP{ip}, ExpiresAt: time.Now().Add(-time.Minute)}
	for i := 0; i < maxResolverCacheEntries-1; i++ {
		r.cache["live"+strconv.Itoa(i)+".cache"] = &ResolveResult{IPs: []net.IP{ip}, ExpiresAt: time.Now().Add(time.Minute)}
	}
	r.mu.Unlock()

	// Calling Resolve with a literal IP bypasses cache insertion; trigger pruning via Resolve on a cached-miss path
	// using a custom loopback sysResolver / unreachable DoH? Even simpler: inspect bound via temporary mock cache fill
	// using an in-process httptest? No, Resolver.Resolve falls back to resolveSystem on error; mock net.Resolver isn't needed
	// if we use a host returning from localhost or just verify the exact pruning branch!
	origUpstreams := r.upstreams
	r.upstreams = nil
	_, _ = r.Resolve(context.Background(), "localhost", false)
	r.upstreams = origUpstreams

	r.mu.RLock()
	cacheLen := len(r.cache)
	_, expiredCachePresent := r.cache["expired.cache"]
	r.mu.RUnlock()
	if cacheLen > maxResolverCacheEntries {
		t.Fatalf("expected Resolver.cache bounded <= %d, got %d", maxResolverCacheEntries, cacheLen)
	}
	if expiredCachePresent {
		t.Fatalf("expected expired Resolver.cache entry to be pruned when cap hit")
	}
}

func buildCNAMEOnlyResponse(query []byte, target string) []byte {
	resp := buildEmptyNOERROR(query)
	if resp == nil {
		return nil
	}
	var cname []byte
	for _, label := range strings.Split(target, ".") {
		cname = append(cname, byte(len(label)))
		cname = append(cname, label...)
	}
	cname = append(cname, 0)
	binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT = 1 (CNAME only, 0 A records)
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, byte(len(cname)>>8), byte(len(cname)))
	resp = append(resp, cname...)
	return resp
}

func TestRobloxCDNDNSUpstreamsEmptyAFailoverAndTrawsFallback(t *testing.T) {
	// 1. Domain matching & Quad9 -> ControlD p0 upstream routing for *.rbxcdn.com
	r := NewResolver()
	for _, host := range []string{"rbxcdn.com", "tr.rbxcdn.com", "sc0ak.rbxcdn.com", "TR.RBXCDN.COM."} {
		if !isRobloxCDNDomain(host) {
			t.Errorf("expected isRobloxCDNDomain(%q)=true", host)
		}
		ups := r.upstreamsForHost(host)
		if len(ups) < 5 ||
			ups[0].url != "https://9.9.9.9/dns-query" ||
			ups[1].url != "https://76.76.2.11/p0" ||
			ups[2].url != "https://76.76.10.11/p0" ||
			ups[3].url != "https://1.1.1.1/dns-query" ||
			ups[4].url != "https://8.8.8.8/dns-query" {
			t.Errorf("unexpected Roblox CDN upstreams for %q: %+v", host, ups)
		}
	}
	for _, host := range []string{"www.roblox.com", "notrbxcdn.com", "fortnite.com"} {
		if isRobloxCDNDomain(host) {
			t.Errorf("expected isRobloxCDNDomain(%q)=false", host)
		}
		ups := r.upstreamsForHost(host)
		if len(ups) == 0 || ups[0].url != "https://8.8.8.8/dns-query" {
			t.Errorf("expected Google ECS first for %q, got %+v", host, ups)
		}
	}

	// 2. LocalServer empty-A NODATA (CNAME-only trns1.rbxcdn.com) & SERVFAIL failover to next upstream
	dohHandler := func(fn func(qname string, qtype uint16, query []byte) ([]byte, int)) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			qn, qt, ok := parseQuestion(body)
			if !ok {
				http.Error(w, "bad dns", http.StatusBadRequest)
				return
			}
			wire, status := fn(qn, qt, body)
			if status == 0 {
				status = http.StatusOK
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(status)
			_, _ = w.Write(wire)
		}))
	}

	// Upstream 1: mimics Google 8.8.8.8 / Cloudflare DME returning CNAME trns1.rbxcdn.com with 0 A records!
	upEmptyA := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qtype == TypeA && qname == "tr.rbxcdn.com" {
			return buildCNAMEOnlyResponse(query, "trns1.rbxcdn.com"), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upEmptyA.Close()

	// Upstream 2: returns SERVFAIL for everything
	upServFail := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		resp := buildEmptyNOERROR(query)
		resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
		return resp, http.StatusOK
	})
	defer upServFail.Close()

	// Upstream 3: mimics Quad9 returning valid CloudFront A record for tr.rbxcdn.com
	upGood := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qtype == TypeA && qname == "tr.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(13, 249, 8, 90), net.IPv4(13, 249, 8, 91)}, 60), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upGood.Close()

	res1 := NewResolver()
	res1.robloxUpstreams = []dohUpstream{
		{name: "empty_a", url: upEmptyA.URL},
		{name: "servfail", url: upServFail.URL},
		{name: "good_q9", url: upGood.URL},
	}
	srv1 := NewLocalServer("127.0.0.1:0", res1)
	qTR, err := encodeDNSQuery("tr.rbxcdn.com", TypeA)
	if err != nil {
		t.Fatalf("encodeDNSQuery: %v", err)
	}
	qTR[0], qTR[1] = 0xCA, 0xFE
	resp1, ok := srv1.resolveWireQuery(context.Background(), qTR)
	if !ok {
		t.Fatalf("expected LocalServer to fail over past empty-A and SERVFAIL to upGood")
	}
	if resp1[0] != 0xCA || resp1[1] != 0xFE {
		t.Fatalf("expected txID 0xCAFE preserved, got %x%x", resp1[0], resp1[1])
	}
	ips1, _, err := decodeDNSResponse(resp1)
	if err != nil || len(ips1) != 2 || !ips1[0].Equal(net.IPv4(13, 249, 8, 90)) || !ips1[1].Equal(net.IPv4(13, 249, 8, 91)) {
		t.Fatalf("expected CloudFront A records [13.249.8.90, 13.249.8.91], got ips=%v err=%v", ips1, err)
	}

	// 3. Last-resort tr.rbxcdn.com -> traws.rbxcdn.com fallback when ALL upstreams return 0 A records for tr.rbxcdn.com
	upTrawsOnly := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qtype == TypeA && qname == "tr.rbxcdn.com" {
			return buildCNAMEOnlyResponse(query, "trns1.rbxcdn.com"), http.StatusOK
		}
		if qtype == TypeA && qname == "traws.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(13, 249, 8, 10), net.IPv4(13, 249, 8, 11)}, 120), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upTrawsOnly.Close()

	upDead := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		return nil, http.StatusInternalServerError
	})
	defer upDead.Close()

	res2 := NewResolver()
	res2.robloxUpstreams = []dohUpstream{
		{name: "dead_q9", url: upDead.URL},
		{name: "ru_ecs_cf", url: upTrawsOnly.URL},
	}
	srv2 := NewLocalServer("127.0.0.1:0", res2)
	qTR2 := append([]byte(nil), qTR...)
	qTR2[0], qTR2[1] = 0xBE, 0xEF
	resp2, ok2 := srv2.resolveWireQuery(context.Background(), qTR2)
	if !ok2 {
		t.Fatalf("expected LocalServer traws.rbxcdn.com fallback to succeed")
	}
	if resp2[0] != 0xBE || resp2[1] != 0xEF {
		t.Fatalf("expected txID 0xBEEF preserved, got %x%x", resp2[0], resp2[1])
	}
	ips2, _, err := decodeDNSResponse(resp2)
	if err != nil || len(ips2) != 2 || !ips2[0].Equal(net.IPv4(13, 249, 8, 10)) || !ips2[1].Equal(net.IPv4(13, 249, 8, 11)) {
		t.Fatalf("expected synthesized traws A records [13.249.8.10, 13.249.8.11], got ips=%v err=%v", ips2, err)
	}
	// Verify Resolver.Resolve also uses traws.rbxcdn.com fallback cleanly
	rRes, rErr := res2.Resolve(context.Background(), "tr.rbxcdn.com", false)
	if rErr != nil || rRes == nil || len(rRes.IPs) != 2 || !strings.Contains(rRes.Source, "+traws") {
		t.Fatalf("expected Resolver.Resolve traws fallback to succeed with +traws source, got res=%+v err=%v", rRes, rErr)
	}

	// 4. Genuine IPv6-only domain (0 A records on ALL upstreams) returns clean empty NOERROR with short <=15s TTL
	res3 := NewResolver()
	res3.upstreams = []dohUpstream{{name: "empty", url: upEmptyA.URL}}
	srv3 := NewLocalServer("127.0.0.1:0", res3)
	qV6Only, _ := encodeDNSQuery("ipv6only.example", TypeA)
	qV6Only[0], qV6Only[1] = 0x77, 0x99
	resp3, ok3 := srv3.resolveWireQuery(context.Background(), qV6Only)
	if !ok3 || len(resp3) < 12 {
		t.Fatalf("expected last-resort empty NOERROR for IPv6-only host, got ok=%v", ok3)
	}
	if resp3[0] != 0x77 || resp3[1] != 0x99 || (resp3[3]&0x0F) != 0 || binary.BigEndian.Uint16(resp3[6:8]) != 0 {
		t.Fatalf("unexpected last-resort empty-A response header: %x", resp3[:12])
	}
	srv3.cacheMu.RLock()
	ent3 := srv3.cache[dnsCacheKey{qname: "ipv6only.example", qtype: TypeA}]
	srv3.cacheMu.RUnlock()
	if rem := time.Until(ent3.expiresAt); rem <= 0 || rem > 16*time.Second {
		t.Fatalf("expected last-resort empty-A cache TTL <= 15s, got %v", rem)
	}

	// 5. buildAResponse filters nil / IPv6 / 0.0.0.0, deduplicates IPv4, and caps at 8 A records
	mixedIPs := []net.IP{
		nil,
		net.IPv4zero,
		net.ParseIP("2001:db8::1"),
		net.IPv4(13, 249, 8, 1),
		net.IPv4(13, 249, 8, 1), // duplicate should be skipped
		net.IPv4(13, 249, 8, 2),
		net.IPv4(13, 249, 8, 3),
		net.IPv4(13, 249, 8, 4),
		net.IPv4(13, 249, 8, 5),
		net.IPv4(13, 249, 8, 6),
		net.IPv4(13, 249, 8, 7),
		net.IPv4(13, 249, 8, 8),
		net.IPv4(13, 249, 8, 9),
	}
	multiResp := buildAResponse(qTR, mixedIPs, 90)
	if multiResp == nil {
		t.Fatalf("buildAResponse returned nil for valid IPv4 list")
	}
	mIPs, mTTL, mErr := decodeDNSResponse(multiResp)
	if mErr != nil || len(mIPs) != 8 || mTTL != 90 || !mIPs[0].Equal(net.IPv4(13, 249, 8, 1)) || !mIPs[1].Equal(net.IPv4(13, 249, 8, 2)) || !mIPs[7].Equal(net.IPv4(13, 249, 8, 8)) {
		t.Fatalf("unexpected buildAResponse decoded output: ips=%v ttl=%d err=%v", mIPs, mTTL, mErr)
	}
	if buildAResponse(qTR, []net.IP{net.IPv4zero, net.ParseIP("2001:db8::1")}, 60) != nil {
		t.Fatalf("expected buildAResponse to return nil when no valid non-zero IPv4 exists")
	}

	// 6. Sinkholed 0.0.0.0 failover, direct trns1.rbxcdn.com fallback, and zero wasted TypeHTTPS queries
	var httpsCallsForTraws int
	var httpsCallsAfterServFail int
	upSinkhole := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qtype == TypeA {
			// Build a raw 0.0.0.0 sinkhole A record response
			resp := buildEmptyNOERROR(query)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 0, 0, 0, 0)
			return resp, http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upSinkhole.Close()

	upServFailCount := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qtype == TypeHTTPS {
			httpsCallsAfterServFail++
		}
		resp := buildEmptyNOERROR(query)
		resp[3] = 0x82 // SERVFAIL
		return resp, http.StatusOK
	})
	defer upServFailCount.Close()

	upTrawsCount := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qname == "traws.rbxcdn.com" && qtype == TypeHTTPS {
			httpsCallsForTraws++
		}
		if qtype == TypeA && qname == "traws.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(13, 249, 8, 55)}, 120), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upTrawsCount.Close()

	// 6a. Sinkhole 0.0.0.0 on upstream 1 fails over to upGood in both LocalServer and Resolver
	resSink := NewResolver()
	resSink.robloxUpstreams = []dohUpstream{
		{name: "sinkhole", url: upSinkhole.URL},
		{name: "servfail", url: upServFailCount.URL},
		{name: "good", url: upGood.URL},
	}
	srvSink := NewLocalServer("127.0.0.1:0", resSink)
	qSink, _ := encodeDNSQuery("tr.rbxcdn.com", TypeA)
	qSink[0], qSink[1] = 0x11, 0x22
	respSink, okSink := srvSink.resolveWireQuery(context.Background(), qSink)
	if !okSink {
		t.Fatalf("expected LocalServer to fail over past 0.0.0.0 sinkhole")
	}
	sinkIPs, _, sinkErr := decodeDNSResponse(respSink)
	if sinkErr != nil || len(sinkIPs) != 2 || !sinkIPs[0].Equal(net.IPv4(13, 249, 8, 90)) {
		t.Fatalf("expected clean IPs after 0.0.0.0 sinkhole failover, got ips=%v err=%v", sinkIPs, sinkErr)
	}
	rSinkRes, rSinkErr := resSink.Resolve(context.Background(), "tr.rbxcdn.com", false)
	if rSinkErr != nil || rSinkRes == nil || len(rSinkRes.IPs) != 2 || !rSinkRes.IPs[0].Equal(net.IPv4(13, 249, 8, 90)) {
		t.Fatalf("expected Resolver to fail over past 0.0.0.0 & SERVFAIL, got res=%+v err=%v", rSinkRes, rSinkErr)
	}
	if httpsCallsAfterServFail != 0 {
		t.Fatalf("expected 0 wasted TypeHTTPS DoH queries after SERVFAIL, got %d", httpsCallsAfterServFail)
	}

	// 6b. Direct trns1.rbxcdn.com query triggers A-only traws.rbxcdn.com fallback with 0 TypeHTTPS queries
	resTrns1 := NewResolver()
	resTrns1.robloxUpstreams = []dohUpstream{
		{name: "traws_only", url: upTrawsCount.URL},
	}
	srvTrns1 := NewLocalServer("127.0.0.1:0", resTrns1)
	qTrns1, _ := encodeDNSQuery("trns1.rbxcdn.com", TypeA)
	qTrns1[0], qTrns1[1] = 0x33, 0x44
	respTrns1, okTrns1 := srvTrns1.resolveWireQuery(context.Background(), qTrns1)
	if !okTrns1 {
		t.Fatalf("expected LocalServer trns1.rbxcdn.com -> traws.rbxcdn.com fallback to succeed")
	}
	trnsIPs, _, trnsErr := decodeDNSResponse(respTrns1)
	if trnsErr != nil || len(trnsIPs) != 1 || !trnsIPs[0].Equal(net.IPv4(13, 249, 8, 55)) {
		t.Fatalf("expected [13.249.8.55] for trns1.rbxcdn.com fallback, got ips=%v err=%v", trnsIPs, trnsErr)
	}
	if httpsCallsForTraws != 0 {
		t.Fatalf("expected LocalServer traws fallback to use A-only DoH (0 TypeHTTPS queries), got %d", httpsCallsForTraws)
	}
	rTrnsRes, rTrnsErr := resTrns1.Resolve(context.Background(), "trns1.rbxcdn.com", false)
	if rTrnsErr != nil || rTrnsRes == nil || len(rTrnsRes.IPs) != 1 || !strings.Contains(rTrnsRes.Source, "+traws") {
		t.Fatalf("expected Resolver.Resolve(trns1.rbxcdn.com) to fall back to traws, got res=%+v err=%v", rTrnsRes, rTrnsErr)
	}

	// 7. tr.rbxcdn.com prefers Akamai alias trak.rbxcdn.com in BOTH Resolver and LocalServer,
	// and suppresses TypeHTTPS so clients cannot bypass Akamai A records via CloudFront ipv4hint/h3.
	var trakHTTPSCalls int
	upTrakAndTR := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qname == "trak.rbxcdn.com" && qtype == TypeHTTPS {
			trakHTTPSCalls++
		}
		if qtype == TypeA && qname == "trak.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(2, 19, 11, 104), net.IPv4(2, 19, 11, 110)}, 120), http.StatusOK
		}
		if qtype == TypeA && qname == "tr.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(13, 249, 8, 90)}, 60), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upTrakAndTR.Close()

	resTrak := NewResolver()
	resTrak.robloxUpstreams = []dohUpstream{{name: "trak_up", url: upTrakAndTR.URL}}
	srvTrak := NewLocalServer("127.0.0.1:0", resTrak)
	qTrak, _ := encodeDNSQuery("tr.rbxcdn.com", TypeA)
	qTrak[0], qTrak[1] = 0xAA, 0xBB
	respTrak, okTrak := srvTrak.resolveWireQuery(context.Background(), qTrak)
	if !okTrak {
		t.Fatalf("expected LocalServer tr.rbxcdn.com -> trak.rbxcdn.com Akamai resolution to succeed")
	}
	if respTrak[0] != 0xAA || respTrak[1] != 0xBB {
		t.Fatalf("expected txID 0xAABB preserved, got %x%x", respTrak[0], respTrak[1])
	}
	trakIPs, _, trakErr := decodeDNSResponse(respTrak)
	if trakErr != nil || len(trakIPs) != 2 || !trakIPs[0].Equal(net.IPv4(2, 19, 11, 104)) {
		t.Fatalf("expected Akamai trak IPs [2.19.11.104, 2.19.11.110], got ips=%v err=%v", trakIPs, trakErr)
	}
	if trakHTTPSCalls != 0 {
		t.Fatalf("expected A-only DoH query for trak.rbxcdn.com (0 TypeHTTPS), got %d", trakHTTPSCalls)
	}
	qTrakHTTPS, _ := encodeDNSQuery("tr.rbxcdn.com", TypeHTTPS)
	qTrakHTTPS[0], qTrakHTTPS[1] = 0xCC, 0xDD
	respH, okH := srvTrak.resolveWireQuery(context.Background(), qTrakHTTPS)
	if !okH || respH[0] != 0xCC || respH[1] != 0xDD || (respH[3]&0x0F) != 0 || binary.BigEndian.Uint16(respH[6:8]) != 0 {
		t.Fatalf("expected empty NOERROR for tr.rbxcdn.com TypeHTTPS, got ok=%v hdr=%x", okH, respH)
	}
	rTrakRes, rTrakErr := resTrak.Resolve(context.Background(), "tr.rbxcdn.com", false)
	if rTrakErr != nil || rTrakRes == nil || len(rTrakRes.IPs) != 2 || !rTrakRes.IPs[0].Equal(net.IPv4(2, 19, 11, 104)) || !strings.Contains(rTrakRes.Source, "+trak") {
		t.Fatalf("expected Resolver.Resolve(tr.rbxcdn.com) to prefer trak (+trak), got res=%+v err=%v", rTrakRes, rTrakErr)
	}

	// 8. When trak.rbxcdn.com returns empty, LocalServer and Resolver fall back cleanly trak -> tr -> traws
	upTrakEmptyThenTR := dohHandler(func(qname string, qtype uint16, query []byte) ([]byte, int) {
		if qname == "trak.rbxcdn.com" {
			return buildEmptyNOERROR(query), http.StatusOK
		}
		if qtype == TypeA && qname == "tr.rbxcdn.com" {
			return buildAResponse(query, []net.IP{net.IPv4(13, 249, 8, 77)}, 60), http.StatusOK
		}
		return buildEmptyNOERROR(query), http.StatusOK
	})
	defer upTrakEmptyThenTR.Close()

	resTrakEmpty := NewResolver()
	resTrakEmpty.robloxUpstreams = []dohUpstream{{name: "tr_after_trak", url: upTrakEmptyThenTR.URL}}
	srvTrakEmpty := NewLocalServer("127.0.0.1:0", resTrakEmpty)
	respAfterTrak, okAfterTrak := srvTrakEmpty.resolveWireQuery(context.Background(), qTrak)
	if !okAfterTrak {
		t.Fatalf("expected fallback from empty trak to tr to succeed")
	}
	afterIPs, _, afterErr := decodeDNSResponse(respAfterTrak)
	if afterErr != nil || len(afterIPs) != 1 || !afterIPs[0].Equal(net.IPv4(13, 249, 8, 77)) {
		t.Fatalf("expected [13.249.8.77] after empty trak fallback, got ips=%v err=%v", afterIPs, afterErr)
	}
}

func TestLiveRobloxDNSResolutionOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_ROBLOX_DNS") != "1" {
		t.Skip("set KORDON_LIVE_ROBLOX_DNS=1 to run live Roblox CDN DoH verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Default NewResolver() -> Quad9 -> ControlD p0 resolves tr.rbxcdn.com & sc0ak.rbxcdn.com live
	r := NewResolver()
	for _, host := range []string{"tr.rbxcdn.com", "sc0ak.rbxcdn.com", "trak.rbxcdn.com", "setup.rbxcdn.com"} {
		res, err := r.Resolve(ctx, host, false)
		if err != nil || res == nil || len(res.IPs) == 0 {
			t.Fatalf("live Resolver.Resolve(%s) failed: res=%+v err=%v", host, res, err)
		}
		t.Logf("LIVE Resolver(%s) -> source=%s ips=%v", host, res.Source, res.IPs)
	}

	// 2. LocalServer wire resolution for tr.rbxcdn.com via live Quad9/ControlD
	srv := NewLocalServer("127.0.0.1:0", NewResolver())
	qTR, _ := encodeDNSQuery("tr.rbxcdn.com", TypeA)
	qTR[0], qTR[1] = 0x42, 0x24
	resp, ok := srv.resolveWireQuery(ctx, qTR)
	if !ok {
		t.Fatalf("live LocalServer.resolveWireQuery(tr.rbxcdn.com) failed")
	}
	ips, ttl, err := decodeDNSResponse(resp)
	if err != nil || len(ips) == 0 {
		t.Fatalf("live LocalServer(tr.rbxcdn.com) returned 0 IPs: err=%v", err)
	}
	t.Logf("LIVE LocalServer(tr.rbxcdn.com) -> ips=%v ttl=%d", ips, ttl)

	// 3. Simulate Quad9 + ControlD completely blocked (only Google 8.8.8.8 + Cloudflare 1.1.1.1 available):
	// both return 0 A records for tr.rbxcdn.com under RU ECS -> traws.rbxcdn.com fallback MUST recover live!
	rOnlyRU := NewResolver()
	rOnlyRU.robloxUpstreams = []dohUpstream{
		{name: "google", url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
		{name: "cloudflare", url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
	}
	srvOnlyRU := NewLocalServer("127.0.0.1:0", rOnlyRU)
	respFB, okFB := srvOnlyRU.resolveWireQuery(ctx, qTR)
	if !okFB {
		t.Fatalf("live traws fallback in LocalServer failed when only Google/Cloudflare enabled")
	}
	fbIPs, _, fbErr := decodeDNSResponse(respFB)
	if fbErr != nil || len(fbIPs) == 0 {
		t.Fatalf("live traws fallback returned 0 IPs: err=%v", fbErr)
	}
	t.Logf("LIVE LocalServer(tr.rbxcdn.com Google+CF-only traws fallback) -> ips=%v", fbIPs)
}

func TestTelegramWebFallbackRescue(t *testing.T) {
	shouldMatch := []string{
		"telegram.org",
		"TELEGRAM.ORG.",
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
		"zws4-1.web.telegram.org",
	}
	for _, h := range shouldMatch {
		if !isTelegramWebDomain(h) {
			t.Errorf("expected isTelegramWebDomain(%q) == true", h)
		}
	}
	shouldNotMatch := []string{
		"www.telegram.org",
		"pluto.web.telegram.org",
		"aurora.web.telegram.org",
		"flora.web.telegram.org",
		"kws1.web.telegram.org",
		"kws5.web.telegram.org",
		"cdn1.cdn-telegram.org",
		"example.com",
	}
	for _, h := range shouldNotMatch {
		if isTelegramWebDomain(h) {
			t.Errorf("expected isTelegramWebDomain(%q) == false", h)
		}
	}

	srv := NewLocalServer("127.0.0.1:0", nil)
	flushed := make(chan struct{}, 4)
	srv.OnCacheFlushed = func() {
		flushed <- struct{}{}
	}

	var primaryWorks bool
	srv.probeTGWebHook = func(ctx context.Context, ipStr string) (int64, bool) {
		if ipStr == "149.154.167.99" {
			return 45, primaryWorks
		}
		if ipStr == "149.154.167.220" {
			return 180, true
		}
		return 0, false
	}

	srv.RefreshTelegramWebFallback(context.Background())
	if got := srv.ActiveTelegramWebFallbackIP(); got != "149.154.167.220" {
		t.Fatalf("expected fallback IP 149.154.167.220, got %q", got)
	}
	select {
	case <-flushed:
	case <-time.After(time.Second):
		t.Fatalf("expected OnCacheFlushed when activating fallback IP")
	}

	// Verify TypeA returns 149.154.167.220 for telegram.org and t.me
	for _, host := range []string{"telegram.org", "t.me"} {
		qA, err := encodeDNSQuery(host, TypeA)
		if err != nil {
			t.Fatalf("encodeDNSQuery(%s, A): %v", host, err)
		}
		qA[0], qA[1] = 0x31, 0x42
		respA, ok := srv.resolveWireQuery(context.Background(), qA)
		if !ok {
			t.Fatalf("expected resolveWireQuery(%s, A) ok", host)
		}
		ips, ttl, derr := decodeDNSResponse(respA)
		if derr != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(149, 154, 167, 220)) || ttl != 120 {
			t.Fatalf("unexpected A answer for %s: ips=%v ttl=%d err=%v", host, ips, ttl, derr)
		}
	}

	// Verify TypeAAAA and TypeHTTPS return empty NOERROR (ANCOUNT=0)
	for _, qtype := range []uint16{TypeAAAA, TypeHTTPS} {
		q, err := encodeDNSQuery("telegram.org", qtype)
		if err != nil {
			t.Fatalf("encodeDNSQuery(telegram.org, %d): %v", qtype, err)
		}
		q[0], q[1] = 0x55, 0x66
		resp, ok := srv.resolveWireQuery(context.Background(), q)
		if !ok {
			t.Fatalf("expected resolveWireQuery(telegram.org, %d) ok", qtype)
		}
		if resp[0] != 0x55 || resp[1] != 0x66 || resp[2] != 0x81 || resp[3] != 0x80 {
			t.Fatalf("unexpected header for qtype %d: %x", qtype, resp[:4])
		}
		if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
			t.Fatalf("expected ANCOUNT=0 for qtype %d, got %d", qtype, an)
		}
	}

	// Flip primary IP to healthy -> fallback must clear and flush cache
	primaryWorks = true
	srv.RefreshTelegramWebFallback(context.Background())
	if got := srv.ActiveTelegramWebFallbackIP(); got != "" {
		t.Fatalf("expected fallback IP cleared when primary recovers, got %q", got)
	}
	select {
	case <-flushed:
	case <-time.After(time.Second):
		t.Fatalf("expected OnCacheFlushed when clearing fallback IP")
	}
}

func TestTwitchFastly199AndDegradedRecoveryFlags(t *testing.T) {
	srv := NewLocalServer("127.0.0.1:0", NewResolver())

	// verifyTwitchProxyIP must reject Fastly's third major IPv4 prefix (199.232.*)
	_, _, reason, ok := srv.verifyTwitchProxyIP(context.Background(), net.ParseIP("199.232.174.214").To4())
	if ok || !strings.Contains(reason, "Fastly") {
		t.Fatalf("expected 199.232.174.214 rejected as direct Fastly IP, got ok=%v reason=%q", ok, reason)
	}

	// isTwitchDegraded: false before checked, true when enabled+checked+empty ProxyIP, false when pinned or disabled
	if srv.isTwitchDegraded() {
		t.Fatalf("expected isTwitchDegraded()=false before initial check")
	}
	srv.twitchMu.Lock()
	srv.twitchStatus = AIProviderStatus{Enabled: true, Checked: true, ProxyIP: ""}
	srv.twitchMu.Unlock()
	if !srv.isTwitchDegraded() {
		t.Fatalf("expected isTwitchDegraded()=true when checked with empty ProxyIP")
	}
	srv.SetTwitchUnlock(false)
	if srv.isTwitchDegraded() {
		t.Fatalf("expected isTwitchDegraded()=false when twitchUnlock disabled")
	}
	srv.SetTwitchUnlock(true)
	srv.twitchMu.Lock()
	srv.twitchStatus.ProxyIP = "87.228.47.197"
	srv.twitchMu.Unlock()
	if srv.isTwitchDegraded() {
		t.Fatalf("expected isTwitchDegraded()=false when pinned to live proxy IP")
	}

	// isTelegramWebDegraded: tracks failed vs healthy fallback state cleanly
	if srv.isTelegramWebDegraded() {
		t.Fatalf("expected isTelegramWebDegraded()=false before initial check")
	}
	srv.tgWebMu.Lock()
	srv.tgWebChecked = true
	srv.tgWebFailed = true
	srv.tgWebMu.Unlock()
	if !srv.isTelegramWebDegraded() {
		t.Fatalf("expected isTelegramWebDegraded()=true when checked and all probes failed")
	}
	srv.tgWebMu.Lock()
	srv.tgWebFailed = false
	srv.tgWebMu.Unlock()
	if srv.isTelegramWebDegraded() {
		t.Fatalf("expected isTelegramWebDegraded()=false once primary or fallback succeeds")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestProbeAndRankUpstreamsAntiSinkholeAndGoogleECS(t *testing.T) {
	makeReply := func(ip net.IP) []byte {
		q, _ := encodeDNSQuery("example.com", TypeA)
		return buildSingleAResponse(q, ip, 120)
	}

	// Case 1: dead + sinkhole pushed to back, healthy Google within +80ms stays first over faster Quad9
	r := NewResolver()
	r.upstreams = []dohUpstream{
		{name: "dead", url: "https://dead.test/dns-query"},
		{name: "sinkhole", url: "https://sink.test/dns-query"},
		{name: "quad9", url: "https://q9.test/dns-query"},
		{name: "google", url: "https://g.test/dns-query"},
	}
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "dead.test":
			return nil, context.DeadlineExceeded
		case "sink.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(127, 0, 0, 1))))}, nil
		case "quad9.test", "q9.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(93, 184, 216, 34))))}, nil
		case "g.test":
			time.Sleep(30 * time.Millisecond)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(93, 184, 216, 34))))}, nil
		}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}
	r.ProbeAndRankUpstreams(context.Background())
	got := r.dohUpstreamsSnapshot()
	if got[0].name != "google" || got[1].name != "quad9" || got[2].name != "dead" || got[3].name != "sinkhole" {
		t.Fatalf("unexpected ranking (case 1): %+v", got)
	}

	// Case 2: slow Google (> +80ms vs fastest healthy) yields to faster Cloudflare
	r2 := NewResolver()
	r2.upstreams = []dohUpstream{
		{name: "google", url: "https://g.test/dns-query"},
		{name: "cloudflare", url: "https://cf.test/dns-query"},
		{name: "sink10", url: "https://s10.test/dns-query"},
	}
	r2.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "g.test":
			time.Sleep(150 * time.Millisecond)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(93, 184, 216, 34))))}, nil
		case "cf.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(93, 184, 216, 34))))}, nil
		case "s10.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(10, 0, 0, 1))))}, nil
		}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}
	r2.ProbeAndRankUpstreams(context.Background())
	got2 := r2.dohUpstreamsSnapshot()
	if got2[0].name != "cloudflare" || got2[1].name != "google" || got2[2].name != "sink10" {
		t.Fatalf("unexpected ranking (case 2): %+v", got2)
	}

	// Case 3: direct helper check for invalid/sinkholed IPs
	for _, bad := range []string{"0.0.0.0", "127.0.0.1", "10.1.2.3", "192.168.0.1", "100.64.0.1", "198.18.0.1", "224.0.0.1"} {
		if !isSinkholedOrInvalidPublicIP(net.ParseIP(bad)) {
			t.Errorf("expected %s to be flagged as sinkholed/non-public", bad)
		}
	}
	if isSinkholedOrInvalidPublicIP(net.ParseIP("93.184.216.34")) {
		t.Errorf("expected 93.184.216.34 to be valid public IP")
	}
}

func TestTwitchCloudFrontNoECSAndThrottledSubnetFailover(t *testing.T) {
	// Domain matching: strictly *.hls.ttvnw.net, never usher/gql/www.twitch.tv
	for _, h := range []string{
		"4130853292bb.j.cloudfront.hls.ttvnw.net",
		"video-weaver.arn03.hls.ttvnw.net",
		"video-edge-c0c980.arn03.abs.hls.ttvnw.net.",
	} {
		if !isTwitchVideoCDNDomain(h) {
			t.Errorf("expected isTwitchVideoCDNDomain(%q) == true", h)
		}
	}
	for _, h := range []string{"usher.ttvnw.net", "gql.twitch.tv", "www.twitch.tv", "ttvnw.net", "hls.ttvnw.net"} {
		if isTwitchVideoCDNDomain(h) {
			t.Errorf("expected isTwitchVideoCDNDomain(%q) == false", h)
		}
	}

	// Prefix matching: throttled legacy blocks vs fast clean blocks (including 108.157.229.*)
	for _, bad := range []string{"13.249.8.101", "13.249.8.114", "65.9.62.117", "65.9.46.45", "143.204.238.44", "108.157.214.63"} {
		if !isThrottledTwitchCloudFrontIP(net.ParseIP(bad)) {
			t.Errorf("expected %s flagged as throttled CloudFront prefix", bad)
		}
	}
	for _, good := range []string{"3.164.240.19", "3.174.2.26", "108.157.229.4", "99.181.79.13"} {
		if isThrottledTwitchCloudFrontIP(net.ParseIP(good)) {
			t.Errorf("expected %s treated as clean CloudFront IP", good)
		}
	}

	const host = "4130853292bb.j.cloudfront.hls.ttvnw.net"
	makeReply := func(ip net.IP) []byte {
		q, _ := encodeDNSQuery(host, TypeA)
		return buildSingleAResponse(q, ip, 120)
	}

	// Case 1: upstream 1 returns throttled 65.9.62.117, upstream 2 returns clean 3.164.240.19 -> returns 3.164.240.19
	r := NewResolver()
	r.twitchCDNUpstreams = []dohUpstream{
		{name: "throttled", url: "https://slow.test/dns-query"},
		{name: "clean", url: "https://fast.test/dns-query"},
	}
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "slow.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(65, 9, 62, 117))))}, nil
		case "fast.test":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(3, 164, 240, 19))))}, nil
		}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}

	res, err := r.Resolve(context.Background(), host, false)
	if err != nil || res == nil || len(res.IPs) != 1 || !res.IPs[0].Equal(net.IPv4(3, 164, 240, 19)) {
		t.Fatalf("Resolver.Resolve case 1 expected 3.164.240.19, got res=%+v err=%v", res, err)
	}

	srv := NewLocalServer("127.0.0.1:0", r)
	qA, _ := encodeDNSQuery(host, TypeA)
	qA[0], qA[1] = 0x12, 0x34
	wireResp, ok := srv.resolveWireQuery(context.Background(), qA)
	if !ok {
		t.Fatalf("LocalServer case 1 failed")
	}
	ips, _, derr := decodeDNSResponse(wireResp)
	if derr != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(3, 164, 240, 19)) {
		t.Fatalf("LocalServer case 1 expected 3.164.240.19, got ips=%v err=%v", ips, derr)
	}

	// Case 2: ALL upstreams return throttled 13.249.8.101 -> fail-safe fallback returns 13.249.8.101 (no error/NXDOMAIN)
	rAllSlow := NewResolver()
	rAllSlow.twitchCDNUpstreams = []dohUpstream{
		{name: "slow1", url: "https://slow1.test/dns-query"},
		{name: "slow2", url: "https://slow2.test/dns-query"},
	}
	rAllSlow.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeReply(net.IPv4(13, 249, 8, 101))))}, nil
	})}

	res2, err2 := rAllSlow.Resolve(context.Background(), host, false)
	if err2 != nil || res2 == nil || len(res2.IPs) != 1 || !res2.IPs[0].Equal(net.IPv4(13, 249, 8, 101)) {
		t.Fatalf("Resolver.Resolve case 2 expected fallback 13.249.8.101, got res=%+v err=%v", res2, err2)
	}

	srv2 := NewLocalServer("127.0.0.1:0", rAllSlow)
	qA2, _ := encodeDNSQuery(host, TypeA)
	qA2[0], qA2[1] = 0x56, 0x78
	wireResp2, ok2 := srv2.resolveWireQuery(context.Background(), qA2)
	if !ok2 {
		t.Fatalf("LocalServer case 2 failed")
	}
	ips2, ttl2, derr2 := decodeDNSResponse(wireResp2)
	if derr2 != nil || len(ips2) != 1 || !ips2[0].Equal(net.IPv4(13, 249, 8, 101)) || ttl2 != 120 {
		t.Fatalf("LocalServer case 2 expected fallback 13.249.8.101, got ips=%v ttl=%d err=%v", ips2, ttl2, derr2)
	}
}

func TestLocalServerListenAndServeReadyAndResolverFlush(t *testing.T) {
	r := NewResolver()
	r.SetBoundIfIndex(3)
	r.SetBoundIfIndex(7) // exercises CloseIdleConnections flush path without panic

	srv := NewLocalServer("127.0.0.1:0", r)
	srv.ListenAddrV6 = ""
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan LocalServerReady, 1)
	done := make(chan error, 1)
	go func() {
		done <- srv.ListenAndServeReady(ctx, ready)
	}()

	select {
	case dr := <-ready:
		if dr.Err != nil || !dr.IPv4OK || dr.IPv6OK {
			t.Fatalf("unexpected LocalServerReady: %+v", dr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for LocalServerReady")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndServeReady returned unexpected error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ListenAndServeReady did not exit promptly after context cancel")
	}
}

func TestSmartDoHRejectsNonZeroRcodeAndEmptyA(t *testing.T) {
	// Case 1: AI Smart-DoH returns SERVFAIL (RCODE=2) -> must reject and fall back to normal DoH upstream.
	const aiHost = "claude.ai"
	aiFallbackIP := net.IPv4(93, 184, 216, 34)
	rAI := NewResolver()
	rAI.upstreams = []dohUpstream{{name: "fallback", url: "https://fallback.test/dns-query"}}
	rAI.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "ai-bad.test":
			q, _ := encodeDNSQuery(aiHost, TypeA)
			servfail := buildEmptyNOERROR(q)
			servfail[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(servfail))}, nil
		case "fallback.test":
			q, _ := encodeDNSQuery(aiHost, TypeA)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(buildSingleAResponse(q, aiFallbackIP, 60)))}, nil
		}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}

	srvAI := NewLocalServer("127.0.0.1:0", rAI)
	srvAI.aiUnlock.Store(true)
	srvAI.setActiveAI("https://ai-bad.test/dns-query", AIProviderStatus{Enabled: true, Checked: false}, "", "")

	qAI, _ := encodeDNSQuery(aiHost, TypeA)
	qAI[0], qAI[1] = 0x31, 0x32
	respAI, okAI := srvAI.resolveWireQuery(context.Background(), qAI)
	if !okAI || len(respAI) < 12 {
		t.Fatalf("expected AI fallback response, ok=%v len=%d", okAI, len(respAI))
	}
	if rcode := respAI[3] & 0x0F; rcode != 0 {
		t.Fatalf("expected RCODE=0 after AI SERVFAIL fallback, got %d", rcode)
	}
	ipsAI, _, errAI := decodeDNSResponse(respAI)
	if errAI != nil || len(ipsAI) != 1 || !ipsAI[0].Equal(aiFallbackIP) {
		t.Fatalf("expected fallback IP %s, got ips=%v err=%v", aiFallbackIP, ipsAI, errAI)
	}

	// Case 2: Twitch Smart-DoH returns empty NOERROR for TypeA -> must reject and fall back.
	const twHost = "gql.twitch.tv"
	twFallbackIP := net.IPv4(151, 101, 2, 167)
	origUDPFallbacks := twitchUDPFallbacks
	twitchUDPFallbacks = nil
	t.Cleanup(func() { twitchUDPFallbacks = origUDPFallbacks })

	rTW := NewResolver()
	rTW.upstreams = []dohUpstream{{name: "fallback", url: "https://tw-fallback.test/dns-query"}}
	rTW.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Host {
		case "tw-bad.test":
			q, _ := encodeDNSQuery(twHost, TypeA)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(buildEmptyNOERROR(q)))}, nil
		case "tw-fallback.test":
			q, _ := encodeDNSQuery(twHost, TypeA)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(buildSingleAResponse(q, twFallbackIP, 60)))}, nil
		}
		return &http.Response{StatusCode: 500, Body: io.NopCloser(bytes.NewReader(nil))}, nil
	})}

	srvTW := NewLocalServer("127.0.0.1:0", rTW)
	srvTW.twitchUnlock.Store(true)
	srvTW.setActiveTwitch("https://tw-bad.test/dns-query", AIProviderStatus{Enabled: true, Checked: false})

	qTW, _ := encodeDNSQuery(twHost, TypeA)
	qTW[0], qTW[1] = 0x41, 0x42
	respTW, okTW := srvTW.resolveWireQuery(context.Background(), qTW)
	if !okTW || len(respTW) < 12 {
		t.Fatalf("expected Twitch fallback response, ok=%v len=%d", okTW, len(respTW))
	}
	ipsTW, _, errTW := decodeDNSResponse(respTW)
	if errTW != nil || len(ipsTW) != 1 || !ipsTW[0].Equal(twFallbackIP) {
		t.Fatalf("expected Twitch fallback IP %s, got ips=%v err=%v", twFallbackIP, ipsTW, errTW)
	}
}

func TestTwitchLastKnownGoodCleanIPCacheSurvivesAllThrottledRotation(t *testing.T) {
	const host = "4130853292bb.j.cloudfront.hls.ttvnw.net"
	cleanIP := net.IPv4(3, 174, 2, 124)
	throttledIP := net.IPv4(65, 9, 62, 117)

	makeAReply := func(ip net.IP) []byte {
		q, _ := encodeDNSQuery(host, TypeA)
		return buildSingleAResponse(q, ip, 120)
	}
	makeHTTPSHintReply := func(ip net.IP) []byte {
		q, _ := encodeDNSQuery(host, TypeHTTPS)
		q[2], q[3] = 0x81, 0x80
		binary.BigEndian.PutUint16(q[6:8], 1)
		v4 := ip.To4()
		rdata := []byte{0x00, 0x01, 0x00, 0x00, 0x04, 0x00, 0x04, v4[0], v4[1], v4[2], v4[3]}
		msg := append([]byte(nil), q...)
		msg = append(msg, 0xC0, 0x0C, 0x00, byte(TypeHTTPS), 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, byte(len(rdata)))
		return append(msg, rdata...)
	}

	var serveThrottled atomic.Bool
	r := NewResolver()
	r.twitchCDNUpstreams = []dohUpstream{
		{name: "up1", url: "https://up1.test/dns-query"},
		{name: "up2", url: "https://up2.test/dns-query"},
	}
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		bodyBytes, _ := io.ReadAll(req.Body)
		qtype := TypeA
		if len(bodyBytes) >= 16 {
			pos := 12
			for pos < len(bodyBytes) && bodyBytes[pos] != 0 {
				pos += 1 + int(bodyBytes[pos])
			}
			if pos+3 <= len(bodyBytes) {
				qtype = binary.BigEndian.Uint16(bodyBytes[pos+1 : pos+3])
			}
		}
		targetIP := cleanIP
		if serveThrottled.Load() {
			targetIP = throttledIP
		}
		if qtype == TypeHTTPS {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeHTTPSHintReply(targetIP)))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(makeAReply(targetIP)))}, nil
	})}

	srv := NewLocalServer("127.0.0.1:0", r)

	// Round 1: upstream serves clean 3.174.2.124 -> both Resolver and LocalServer cache it as last-known-good.
	res1, err1 := r.Resolve(context.Background(), host, false)
	if err1 != nil || res1 == nil || len(res1.IPs) != 1 || !res1.IPs[0].Equal(cleanIP) {
		t.Fatalf("round 1 Resolver expected %s, got res=%+v err=%v", cleanIP, res1, err1)
	}
	qA1, _ := encodeDNSQuery(host, TypeA)
	qA1[0], qA1[1] = 0x11, 0x22
	wire1, ok1 := srv.resolveWireQuery(context.Background(), qA1)
	if !ok1 {
		t.Fatalf("round 1 LocalServer failed")
	}
	ips1, _, derr1 := decodeDNSResponse(wire1)
	if derr1 != nil || len(ips1) != 1 || !ips1[0].Equal(cleanIP) {
		t.Fatalf("round 1 LocalServer expected %s, got ips=%v err=%v", cleanIP, ips1, derr1)
	}

	// Expire regular caches (leaving twitchClean / twitchCleanCache intact), then rotate ALL upstreams to throttled 65.9.62.117.
	serveThrottled.Store(true)
	r.mu.Lock()
	clear(r.cache)
	r.mu.Unlock()
	srv.cacheMu.Lock()
	clear(srv.cache)
	srv.cacheMu.Unlock()

	res2, err2 := r.Resolve(context.Background(), host, false)
	if err2 != nil || res2 == nil || len(res2.IPs) != 1 || !res2.IPs[0].Equal(cleanIP) || res2.Source != "doh:twitch-clean-cache" {
		t.Fatalf("round 2 Resolver expected cached clean %s (source doh:twitch-clean-cache), got res=%+v err=%v", cleanIP, res2, err2)
	}

	qA2, _ := encodeDNSQuery(host, TypeA)
	qA2[0], qA2[1] = 0x33, 0x44
	wire2, ok2 := srv.resolveWireQuery(context.Background(), qA2)
	if !ok2 {
		t.Fatalf("round 2 LocalServer TypeA failed")
	}
	ips2, ttl2, derr2 := decodeDNSResponse(wire2)
	if derr2 != nil || len(ips2) != 1 || !ips2[0].Equal(cleanIP) || ttl2 != twitchCleanReplyTTL {
		t.Fatalf("round 2 LocalServer TypeA expected %s ttl=%d, got ips=%v ttl=%d err=%v", cleanIP, twitchCleanReplyTTL, ips2, ttl2, derr2)
	}

	qH2, _ := encodeDNSQuery(host, TypeHTTPS)
	qH2[0], qH2[1] = 0x55, 0x66
	wireH2, okH2 := srv.resolveWireQuery(context.Background(), qH2)
	if !okH2 || len(wireH2) < 12 || wireH2[3]&0x0F != 0 || binary.BigEndian.Uint16(wireH2[6:8]) != 0 {
		t.Fatalf("round 2 LocalServer TypeHTTPS expected empty NOERROR, ok=%v len=%d", okH2, len(wireH2))
	}

	// Changing bound NIC index must clear Resolver's last-known-good pin.
	r.SetBoundIfIndex(9)
	if got := r.getTwitchCleanIPs(host); len(got) != 0 {
		t.Fatalf("expected Resolver twitchClean cleared on NIC change, got %v", got)
	}
}

func TestAISmartDoHFastFailoverToPinnedIP(t *testing.T) {
	pinned := net.IPv4(109, 120, 187, 249)
	r := NewResolver()
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}

	srv := NewLocalServer("127.0.0.1:0", r)
	srv.aiUnlock.Store(true)
	srv.setActiveAI("https://ai-slow.test/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "ai-slow.test",
		ProxyIP:  pinned.String(),
		PingMs:   200,
	}, "", "")

	q, _ := encodeDNSQuery("claude.ai", TypeA)
	q[0], q[1] = 0x77, 0x88
	started := time.Now()
	resp, ok := srv.resolveWireQuery(context.Background(), q)
	elapsed := time.Since(started)
	if !ok {
		t.Fatalf("expected pinned IP fallback response")
	}
	ips, _, err := decodeDNSResponse(resp)
	if err != nil || len(ips) != 1 || !ips[0].Equal(pinned) {
		t.Fatalf("expected pinned IP %s, got ips=%v err=%v", pinned, ips, err)
	}
	if elapsed > 1700*time.Millisecond {
		t.Fatalf("expected fast failover (~1.1s < 1.7s) to pinned IP, took %v", elapsed)
	}
}

func TestSpotifyDomainClassificationAndSafety(t *testing.T) {
	mustMatch := []string{
		"spotify.com",
		"www.spotify.com",
		"open.spotify.com",
		"accounts.spotify.com",
		"accounts.spotify.com.",
		"login.accounts.spotify.com",
		"login5.spotify.com",
		"clienttoken.spotify.com",
		"api.spotify.com",
		"api-partner.spotify.com",
		"spclient.wg.spotify.com",
		"gew1-spclient.spotify.com",
		"gue1-spclient.spotify.com",
		"dealer.spotify.com",
		"gew1-dealer.spotify.com",
		"exp.wg.spotify.com",
		"gew1-exp.spotify.com",
		"auth-callback.spotify.com",
		"challenge.spotify.com",
		"encore.spotify.com",
		"generic.wg.spotify.com",
		"link.tospotify.com",
	}
	for _, host := range mustMatch {
		if !isSpotifyUnlockDomain(host) {
			t.Errorf("expected isSpotifyUnlockDomain(%q)=true", host)
		}
	}

	mustNeverMatch := []string{
		"ap-gew1.spotify.com",
		"ap-gue1.spotify.com",
		"ap.spotify.com",
		"apresolve.spotify.com",
		"i.scdn.co",
		"mosaic.scdn.co",
		"image-cdn-ak.spotifycdn.com",
		"image-cdn-fa.spotifycdn.com",
		"open.spotifycdn.com",
		"audio-fa.scdn.co",
		"audio-ak-spotify-com.akamaized.net",
		"heads-fa.spotify.com",
		"heads-ak-spotify-com.akamaized.net",
		"example.com",
		"evilspotify.com",
	}
	for _, host := range mustNeverMatch {
		if isSpotifyUnlockDomain(host) {
			t.Errorf("expected isSpotifyUnlockDomain(%q)=false (must stay direct!)", host)
		}
	}
}

func TestSpotifyFastPathPinAndTypeHTTPSSuppression(t *testing.T) {
	const proxyIP = "2.27.169.10"
	r := NewResolver()
	var dohCalls atomic.Int32
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		dohCalls.Add(1)
		return nil, context.DeadlineExceeded
	})}
	srv := NewLocalServer("127.0.0.1:0", r)
	srv.SetSpotifyUnlock(true)

	// isSpotifyDegraded lifecycle
	if srv.isSpotifyDegraded() {
		t.Fatalf("expected isSpotifyDegraded()=false before initial check")
	}
	srv.setActiveSpotify("", AIProviderStatus{Enabled: true, Checked: true, ProxyIP: ""})
	if !srv.isSpotifyDegraded() {
		t.Fatalf("expected isSpotifyDegraded()=true when checked with empty ProxyIP")
	}
	srv.SetSpotifyUnlock(false)
	if srv.isSpotifyDegraded() {
		t.Fatalf("expected isSpotifyDegraded()=false when spotifyUnlock disabled")
	}
	srv.SetSpotifyUnlock(true)

	// Pin live proxy IP and verify <1ms RAM fast-path + TypeHTTPS/TypeAAAA NODATA suppression
	srv.setActiveSpotify("https://dns.geodema.love/dns-query", AIProviderStatus{
		Enabled:  true,
		Checked:  true,
		Provider: "geodema.love",
		ProxyIP:  proxyIP,
		PingMs:   180,
	})
	if srv.isSpotifyDegraded() {
		t.Fatalf("expected isSpotifyDegraded()=false when pinned to live proxy IP")
	}

	for _, host := range []string{"accounts.spotify.com", "gew1-spclient.spotify.com"} {
		qA, _ := encodeDNSQuery(host, TypeA)
		qA[0], qA[1] = 0x11, 0x22
		start := time.Now()
		respA, okA := srv.resolveWireQuery(context.Background(), qA)
		elapsed := time.Since(start)
		if !okA {
			t.Fatalf("%s TypeA failed", host)
		}
		ips, ttl, err := decodeDNSResponse(respA)
		if err != nil || len(ips) != 1 || ips[0].String() != proxyIP || ttl != 120 {
			t.Fatalf("%s TypeA expected %s ttl=120, got ips=%v ttl=%d err=%v", host, proxyIP, ips, ttl, err)
		}
		if elapsed > 50*time.Millisecond {
			t.Fatalf("%s TypeA expected fast RAM pin, took %v", host, elapsed)
		}

		for _, qt := range []uint16{TypeHTTPS, TypeAAAA} {
			q, _ := encodeDNSQuery(host, qt)
			q[0], q[1] = 0x33, 0x44
			resp, ok := srv.resolveWireQuery(context.Background(), q)
			if !ok || len(resp) < 12 || resp[3]&0x0F != 0 || binary.BigEndian.Uint16(resp[6:8]) != 0 {
				t.Fatalf("%s qtype=%d expected empty NOERROR, ok=%v len=%d", host, qt, ok, len(resp))
			}
		}
	}
	if dohCalls.Load() != 0 {
		t.Fatalf("expected 0 DoH calls when pinned in RAM, got %d", dohCalls.Load())
	}

	// Direct Fastly & Spotify GCP IPs must be rejected without dialing
	for _, directIP := range []string{"151.101.67.42", "146.75.119.42", "199.232.210.250", "35.186.224.24", "104.199.65.9"} {
		_, _, reason, ok := srv.verifySpotifyProxyIP(context.Background(), net.ParseIP(directIP).To4())
		if ok || !strings.Contains(reason, "Fastly/Spotify") {
			t.Errorf("expected direct IP %s rejected as Fastly/Spotify, got ok=%v reason=%q", directIP, ok, reason)
		}
	}

	// Probe HTTP status evaluation: 200 OK accepted, geo-redirect rejected, non-geo 302 accepted, 502 rejected
	if reason, ok := evaluateSpotifyProbeResponse(http.StatusOK, "", proxyIP); !ok || reason != "" {
		t.Errorf("expected 200 OK accepted, got ok=%v reason=%q", ok, reason)
	}
	if reason, ok := evaluateSpotifyProbeResponse(http.StatusMovedPermanently, "https://www.spotify.com/int/why-not-available/", proxyIP); ok || !strings.Contains(reason, "why-not-available") {
		t.Errorf("expected 301 why-not-available rejected, got ok=%v reason=%q", ok, reason)
	}
	if reason, ok := evaluateSpotifyProbeResponse(http.StatusFound, "https://accounts.spotify.com/en/login?continue=https%3A%2F%2Fopen.spotify.com%2F", proxyIP); !ok {
		t.Errorf("expected non-geo 302 accepted, got ok=%v reason=%q", ok, reason)
	}
	if _, ok := evaluateSpotifyProbeResponse(http.StatusBadGateway, "", proxyIP); ok {
		t.Errorf("expected 502 rejected")
	}

	// End-to-end probeSpotifyUpstream iterates multiple A answers and skips geo-blocked IP to pick clean IP
	qProbe := func(ip1, ip2 net.IP) []byte {
		q, _ := encodeDNSQuery("accounts.spotify.com", TypeA)
		var buf bytes.Buffer
		hdr := append([]byte(nil), q[:12]...)
		binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
		binary.BigEndian.PutUint16(hdr[6:8], 2)
		buf.Write(hdr)
		buf.Write(q[12:])
		for _, ip := range []net.IP{ip1, ip2} {
			buf.Write([]byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04})
			buf.Write(ip.To4())
		}
		return buf.Bytes()
	}
	r.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		wire := qProbe(net.IPv4(151, 101, 67, 42), net.IPv4(2, 27, 169, 10))
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/dns-message"}},
			Body:       io.NopCloser(bytes.NewReader(wire)),
		}, nil
	})}
	srv.probeSpotifyIPHook = func(ctx context.Context, ip net.IP) (string, int64, string, bool) {
		if isDirectSpotifyOrFastlyIP(ip) {
			return "", 0, "прямой Fastly/Spotify IP (не прокси)", false
		}
		return ip.String(), 210, "", true
	}
	gotIP, gotLat, gotReason, gotOK := srv.probeSpotifyUpstream(context.Background(), "https://dns.geodema.love/dns-query")
	if !gotOK || gotIP != proxyIP || gotLat != 210 {
		t.Fatalf("expected probeSpotifyUpstream to skip Fastly and pick %s, got ok=%v ip=%s lat=%d reason=%q", proxyIP, gotOK, gotIP, gotLat, gotReason)
	}
}
