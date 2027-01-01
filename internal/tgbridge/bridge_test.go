package tgbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kordon/internal/dns"
)

func TestDecodeCFDomainsAndWorkerNormalization(t *testing.T) {
	cases := map[string]string{
		"virkgj.com":     "pclead.co.uk",
		"vmmzovy.com":    "offshor.co.uk",
		"mkuosckvso.com": "cakeisalie.co.uk",
	}
	for enc, want := range cases {
		if got := decodeCFDomain(enc); got != want {
			t.Errorf("decodeCFDomain(%q) = %q, want %q", enc, got, want)
		}
	}

	pool := newDomainPool()
	if len(pool.domains) < 10 {
		t.Fatalf("expected >=10 decoded CF domains, got %d", len(pool.domains))
	}
	pool.MarkGood(4, "cakeisalie.co.uk")
	cands := pool.CandidatesForDC(4)
	if len(cands) == 0 || cands[0] != "cakeisalie.co.uk" {
		t.Fatalf("expected sticky best domain cakeisalie.co.uk first for DC4, got %v", cands[:min(3, len(cands))])
	}
	pool.MarkBad("cakeisalie.co.uk", time.Minute)
	cands2 := pool.CandidatesForDC(4)
	if len(cands2) > 0 && cands2[0] == "cakeisalie.co.uk" {
		t.Fatalf("expected cooled-down domain to be skipped")
	}

	if got := NormalizeWorkerHost("https://My-TG.Workers.Dev/apiws"); got != "my-tg.workers.dev" {
		t.Errorf("NormalizeWorkerHost failed: got %q", got)
	}
	if got := NormalizeWorkerHost("not a host"); got != "" {
		t.Errorf("expected empty for invalid worker host, got %q", got)
	}
}

func makeClientTestInit(secret16 []byte, protoTag [4]byte, dcID int16) ([]byte, cipher.Stream, cipher.Stream) {
	var initBuf [64]byte
	for {
		_, _ = rand.Read(initBuf[:])
		if !isReservedStart(initBuf[:]) {
			break
		}
	}
	copy(initBuf[56:60], protoTag[:])
	binary.LittleEndian.PutUint16(initBuf[60:62], uint16(dcID))

	hEnc := sha256.New()
	hEnc.Write(initBuf[8:40])
	hEnc.Write(secret16)
	encBlk, _ := aes.NewCipher(hEnc.Sum(nil))
	encStream := cipher.NewCTR(encBlk, initBuf[40:56])

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = initBuf[55-i]
	}
	hDec := sha256.New()
	hDec.Write(rev[:32])
	hDec.Write(secret16)
	decBlk, _ := aes.NewCipher(hDec.Sum(nil))
	decStream := cipher.NewCTR(decBlk, rev[32:48])

	var encrypted [64]byte
	encStream.XORKeyStream(encrypted[:], initBuf[:])
	wire := make([]byte, 64)
	copy(wire[:56], initBuf[:56])
	copy(wire[56:64], encrypted[56:64])
	return wire, encStream, decStream
}

func TestMTProtoHandshakeCryptoAndMsgSplitter(t *testing.T) {
	secHex := GenerateSecret()
	sec16, clean, err := ParseSecret("dd" + secHex)
	if err != nil || clean != secHex || len(sec16) != 16 {
		t.Fatalf("ParseSecret failed: clean=%q err=%v", clean, err)
	}

	tag := [4]byte{0xdd, 0xdd, 0xdd, 0xdd}
	wire, cltEnc, _ := makeClientTestInit(sec16, tag, -4) // DC4 media

	parsed, ok := parseClientHandshake(wire, sec16)
	if !ok {
		t.Fatalf("parseClientHandshake failed")
	}
	if parsed.DC != 4 || !parsed.IsMedia || parsed.ProtoTagUint != protoTagPadded {
		t.Fatalf("unexpected parsed handshake: %+v", parsed)
	}

	relayInit, err := generateRelayInit(parsed.ProtoTag, -4)
	if err != nil {
		t.Fatalf("generateRelayInit: %v", err)
	}
	cctx, err := buildCryptoCtx(parsed.ClientPreIV, sec16, relayInit)
	if err != nil {
		t.Fatalf("buildCryptoCtx: %v", err)
	}

	// Verify 2-stage client -> proxy -> telegram CTR re-encryption round-trips cleanly!
	samplePlain := make([]byte, 20)
	binary.LittleEndian.PutUint32(samplePlain[0:4], 16)
	copy(samplePlain[4:], []byte("HELLO_MTPROTO_OK"))

	cltCipher := make([]byte, len(samplePlain))
	cltEnc.XORKeyStream(cltCipher, samplePlain)

	proxyPlain := make([]byte, len(samplePlain))
	cctx.cltDec.XORKeyStream(proxyPlain, cltCipher)
	if !bytes.Equal(proxyPlain, samplePlain) {
		t.Fatalf("client->proxy decrypt mismatch")
	}

	// Verify msgSplitter emits exact MTProto intermediate frame boundary
	sp := newMsgSplitter(protoTagPadded)
	if parts := sp.split(cltCipher[:10], proxyPlain[:10]); len(parts) != 0 {
		t.Fatalf("expected 0 complete parts after partial frame, got %d", len(parts))
	}
	parts := sp.split(cltCipher[10:], proxyPlain[10:])
	if len(parts) != 1 || !bytes.Equal(parts[0], cltCipher) {
		t.Fatalf("expected 1 complete MTProto packet frame, got %d", len(parts))
	}
}

func TestLiveMTProtoReqPQThroughLocalBridgeOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_TGBRIDGE") != "1" {
		t.Skip("set KORDON_LIVE_TGBRIDGE=1 to run live MTProto req_pq_multi -> Telegram resPQ test")
	}

	br := New(dns.NewResolver())
	st, err := br.Start(Config{Enabled: true, Port: 0})
	if err != nil {
		t.Fatalf("Bridge.Start: %v", err)
	}
	defer br.Stop()

	if !st.Running || st.Port == 0 || st.TGLink == "" {
		t.Fatalf("unexpected bridge status: %+v", st)
	}
	sec16, _, err := ParseSecret(st.Secret)
	if err != nil {
		t.Fatalf("ParseSecret: %v", err)
	}

	for _, dc := range []int16{2, 4} {
		start := time.Now()
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.Port))
		c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial local bridge DC%d: %v", dc, err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))

		wireInit, encStream, decStream := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, dc)
		if _, err := c.Write(wireInit); err != nil {
			c.Close()
			t.Fatalf("write init DC%d: %v", dc, err)
		}

		// Send real MTProto req_pq_multi#be7e8ef1 (44 bytes Padded Intermediate)
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		reqFrame := make([]byte, 44)
		binary.LittleEndian.PutUint32(reqFrame[0:4], 40)
		msgID := (uint64(time.Now().Unix()) << 32) &^ 3
		binary.LittleEndian.PutUint64(reqFrame[12:20], msgID)
		binary.LittleEndian.PutUint32(reqFrame[20:24], 20)
		binary.LittleEndian.PutUint32(reqFrame[24:28], 0xbe7e8ef1)
		copy(reqFrame[28:44], nonce[:])

		encReq := make([]byte, len(reqFrame))
		encStream.XORKeyStream(encReq, reqFrame)
		if _, err := c.Write(encReq); err != nil {
			c.Close()
			t.Fatalf("write req_pq_multi DC%d: %v", dc, err)
		}

		// Read and decrypt Telegram's real resPQ#05162463 response!
		decReader := &cipher.StreamReader{S: decStream, R: c}
		var lenBuf [4]byte
		if _, err := io.ReadFull(decReader, lenBuf[:]); err != nil {
			c.Close()
			t.Fatalf("read resPQ len DC%d: %v", dc, err)
		}
		frameLen := binary.LittleEndian.Uint32(lenBuf[:])
		if frameLen < 40 || frameLen > 4096 {
			c.Close()
			t.Fatalf("unexpected resPQ frameLen DC%d: %d", dc, frameLen)
		}
		body := make([]byte, frameLen)
		if _, err := io.ReadFull(decReader, body); err != nil {
			c.Close()
			t.Fatalf("read resPQ body DC%d: %v", dc, err)
		}
		c.Close()

		ctor := binary.LittleEndian.Uint32(body[20:24])
		if ctor != 0x05162463 {
			t.Fatalf("DC%d expected Telegram resPQ constructor 0x05162463, got 0x%08x", dc, ctor)
		}
		if !bytes.Equal(body[24:40], nonce[:]) {
			t.Fatalf("DC%d resPQ nonce mismatch!", dc)
		}
		curSt := br.Status()
		t.Logf("LIVE TELEGRAM DC%d RES_PQ VERIFIED OK! RTT=%dms route=%q bytesUp=%d bytesDown=%d",
			dc, time.Since(start).Milliseconds(), curSt.ActiveRoute, curSt.BytesUp, curSt.BytesDown)
	}
}

func TestH2MTProtoPacketReadAndEncodeReply(t *testing.T) {
	// Dummy identity cipher stream via same key/iv XOR pair
	var key [32]byte
	var iv [16]byte
	blk, _ := aes.NewCipher(key[:])

	// 1. Padded Intermediate (0xdd) unencrypted message (auth_key_id=0) + 12 bytes random padding -> strips padding cleanly!
	plainUnenc := make([]byte, 40)
	binary.LittleEndian.PutUint32(plainUnenc[16:20], 20)
	binary.LittleEndian.PutUint32(plainUnenc[20:24], 0xbe7e8ef1)
	paddedFrame := make([]byte, 4+40+12)
	binary.LittleEndian.PutUint32(paddedFrame[:4], 52)
	copy(paddedFrame[4:44], plainUnenc)
	copy(paddedFrame[44:], []byte("RANDOMPAD123"))

	encWire := make([]byte, len(paddedFrame))
	cipher.NewCTR(blk, iv[:]).XORKeyStream(encWire, paddedFrame)
	got, err := readMTProtoPacket(bytes.NewReader(encWire), cipher.NewCTR(blk, iv[:]), protoTagPadded)
	if err != nil {
		t.Fatalf("readMTProtoPacket unencrypted padded: %v", err)
	}
	if !bytes.Equal(got, plainUnenc) {
		t.Fatalf("stripped unencrypted packet mismatch: got len %d want %d", len(got), len(plainUnenc))
	}

	// 2. Padded Intermediate (0xdd) encrypted MTProto 2.0 (auth_key_id != 0, 24 + 32 = 56 bytes) + 11 bytes random padding
	plainEnc := make([]byte, 56)
	binary.LittleEndian.PutUint64(plainEnc[0:8], 0x1122334455667788)
	encFrame := make([]byte, 4+56+11)
	binary.LittleEndian.PutUint32(encFrame[:4], 67)
	copy(encFrame[4:60], plainEnc)
	copy(encFrame[60:], []byte("12345678901"))

	encWire2 := make([]byte, len(encFrame))
	cipher.NewCTR(blk, iv[:]).XORKeyStream(encWire2, encFrame)
	got2, err := readMTProtoPacket(bytes.NewReader(encWire2), cipher.NewCTR(blk, iv[:]), protoTagPadded)
	if err != nil {
		t.Fatalf("readMTProtoPacket encrypted padded: %v", err)
	}
	if !bytes.Equal(got2, plainEnc) {
		t.Fatalf("stripped encrypted packet mismatch: got len %d want %d", len(got2), len(plainEnc))
	}

	// 3. encodeMTProtoReply round-trip across Abridged (0xef), Intermediate (0xee), Padded (0xdd)
	for _, tag := range []uint32{protoTagAbridged, protoTagIntermediate, protoTagPadded} {
		encoded, err := encodeMTProtoReply(plainEnc, tag)
		if err != nil {
			t.Fatalf("encodeMTProtoReply(0x%08x): %v", tag, err)
		}
		// Decode back via readMTProtoPacket using matching CTR pair
		w := make([]byte, len(encoded))
		cipher.NewCTR(blk, iv[:]).XORKeyStream(w, encoded)
		back, err := readMTProtoPacket(bytes.NewReader(w), cipher.NewCTR(blk, iv[:]), tag)
		if err != nil || !bytes.Equal(back, plainEnc) {
			t.Fatalf("round-trip failed for 0x%08x: err=%v len=%d", tag, err, len(back))
		}
	}
}

func TestWSPoolPopAndClose(t *testing.T) {
	wp := newWSPool()
	c1, c2 := net.Pipe()
	defer c2.Close()
	w := &wsConn{conn: c1}

	wp.mu.Lock()
	wp.idle[4] = []pooledWS{{ws: w, route: "Cloudflare WS (test)", createdAt: time.Now()}}
	wp.mu.Unlock()

	gotWS, route, hit := wp.Pop(4)
	if !hit || gotWS != w || route != "Cloudflare WS (test)" {
		t.Fatalf("expected pool hit, got hit=%v route=%q", hit, route)
	}
	if _, _, hit2 := wp.Pop(4); hit2 {
		t.Fatalf("expected empty pool on second pop")
	}

	// Stale socket (> wsPoolMaxAge) must be evicted and closed
	c3, c4 := net.Pipe()
	defer c4.Close()
	wStale := &wsConn{conn: c3}
	wp.mu.Lock()
	wp.idle[2] = []pooledWS{{ws: wStale, route: "stale", createdAt: time.Now().Add(-2 * wsPoolMaxAge)}}
	wp.mu.Unlock()
	if _, _, hit3 := wp.Pop(2); hit3 || !wStale.IsClosed() {
		t.Fatalf("expected stale socket evicted and closed (hit=%v closed=%v)", hit3, wStale.IsClosed())
	}
	wp.CloseAll()
}

func TestLiveH2MediaAndWSPoolThroughBridgeOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_TGBRIDGE") != "1" {
		t.Skip("set KORDON_LIVE_TGBRIDGE=1 to run live HTTP/2 media & WS pool benchmark")
	}

	br := New(dns.NewResolver())
	st, err := br.Start(Config{Enabled: true, Port: 14450})
	if err != nil {
		t.Fatalf("Bridge.Start: %v", err)
	}
	defer br.Stop()
	sec16, _, _ := ParseSecret(st.Secret)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(st.Port))

	// 1. MEDIA DC-4 (photos/videos) MUST use HTTP/2 Media transport (POST /api) and handle 4 sequential padded packets cleanly!
	cMedia, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial media DC-4: %v", err)
	}
	_ = cMedia.SetDeadline(time.Now().Add(15 * time.Second))
	wireInit, encS, decS := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -4)
	_, _ = cMedia.Write(wireInit)
	dr := &cipher.StreamReader{S: decS, R: cMedia}

	mediaStart := time.Now()
	for r := 0; r < 4; r++ {
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		// Include 8 bytes of random padding (real Telegram Desktop 0xdd padded intermediate!)
		reqFrame := make([]byte, 4+40+8)
		binary.LittleEndian.PutUint32(reqFrame[0:4], 48)
		binary.LittleEndian.PutUint64(reqFrame[12:20], (uint64(time.Now().Unix())<<32)+uint64(r*4))
		binary.LittleEndian.PutUint32(reqFrame[20:24], 20)
		binary.LittleEndian.PutUint32(reqFrame[24:28], 0xbe7e8ef1)
		copy(reqFrame[28:44], nonce[:])
		_, _ = rand.Read(reqFrame[44:])
		encReq := make([]byte, len(reqFrame))
		encS.XORKeyStream(encReq, reqFrame)
		if _, err := cMedia.Write(encReq); err != nil {
			t.Fatalf("media write round %d: %v", r, err)
		}
		var lb [4]byte
		if _, err := io.ReadFull(dr, lb[:]); err != nil {
			t.Fatalf("media read len round %d: %v", r, err)
		}
		fl := binary.LittleEndian.Uint32(lb[:])
		body := make([]byte, fl)
		if _, err := io.ReadFull(dr, body); err != nil {
			t.Fatalf("media read body round %d: %v", r, err)
		}
		if ctor := binary.LittleEndian.Uint32(body[20:24]); ctor != 0x05162463 || !bytes.Equal(body[24:40], nonce[:]) {
			t.Fatalf("media DC-4 bad resPQ round %d: ctor=0x%08x", r, ctor)
		}
	}
	cMedia.Close()
	stMedia := br.Status()
	t.Logf("LIVE H2 MEDIA DC-4 (4 padded packets): total=%dms route=%q", time.Since(mediaStart).Milliseconds(), stMedia.ActiveRoute)

	// 1b. MEDIA DC-2 unknown auth_key_id MUST forward exact MTProto -404 + clean EOF without cooling down
	// the healthy Cloudflare domain, and a fresh DC-2 req_pq_multi immediately after MUST succeed over H2.
	cUnk, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial media DC-2 unknown key: %v", err)
	}
	_ = cUnk.SetDeadline(time.Now().Add(10 * time.Second))
	unkInit, unkEnc, unkDec := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -2)
	if _, err := cUnk.Write(unkInit); err != nil {
		cUnk.Close()
		t.Fatalf("write DC-2 unknown init: %v", err)
	}
	unkPkt := make([]byte, 56)
	_, _ = rand.Read(unkPkt)
	unkPkt[0] = 0x11
	unkPkt[1] = 0x22
	writePaddedFrame(t, cUnk, unkEnc, unkPkt)
	errReply := readPaddedReply(t, cUnk, unkDec)
	if len(errReply) != 4 || int32(binary.LittleEndian.Uint32(errReply)) != -404 {
		cUnk.Close()
		t.Fatalf("expected DC-2 unknown auth_key_id reply -404, got %x", errReply)
	}
	var eofBuf [16]byte
	if n, err := cUnk.Read(eofBuf[:]); err != io.EOF || n != 0 {
		cUnk.Close()
		t.Fatalf("expected clean EOF after DC-2 -404, got n=%d err=%v", n, err)
	}
	cUnk.Close()

	cDC2, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial media DC-2 req_pq_multi: %v", err)
	}
	_ = cDC2.SetDeadline(time.Now().Add(10 * time.Second))
	dc2Init, dc2Enc, dc2Dec := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -2)
	_, _ = cDC2.Write(dc2Init)
	var nonceDC2 [16]byte
	_, _ = rand.Read(nonceDC2[:])
	reqDC2 := make([]byte, 4+40+4)
	binary.LittleEndian.PutUint32(reqDC2[0:4], 44)
	binary.LittleEndian.PutUint64(reqDC2[12:20], (uint64(time.Now().Unix())<<32)&^3)
	binary.LittleEndian.PutUint32(reqDC2[20:24], 20)
	binary.LittleEndian.PutUint32(reqDC2[24:28], 0xbe7e8ef1)
	copy(reqDC2[28:44], nonceDC2[:])
	_, _ = rand.Read(reqDC2[44:])
	encDC2 := make([]byte, len(reqDC2))
	dc2Enc.XORKeyStream(encDC2, reqDC2)
	if _, err := cDC2.Write(encDC2); err != nil {
		cDC2.Close()
		t.Fatalf("write DC-2 req_pq_multi: %v", err)
	}
	drDC2 := &cipher.StreamReader{S: dc2Dec, R: cDC2}
	var lbDC2 [4]byte
	if _, err := io.ReadFull(drDC2, lbDC2[:]); err != nil {
		cDC2.Close()
		t.Fatalf("read DC-2 resPQ len: %v", err)
	}
	bodyDC2 := make([]byte, binary.LittleEndian.Uint32(lbDC2[:]))
	if _, err := io.ReadFull(drDC2, bodyDC2); err != nil {
		cDC2.Close()
		t.Fatalf("read DC-2 resPQ body: %v", err)
	}
	cDC2.Close()
	if ctor := binary.LittleEndian.Uint32(bodyDC2[20:24]); ctor != 0x05162463 || !bytes.Equal(bodyDC2[24:40], nonceDC2[:]) {
		t.Fatalf("DC-2 H2 req_pq_multi after -404 failed: ctor=0x%08x", ctor)
	}
	stDC2 := br.Status()
	t.Logf("LIVE H2 MEDIA DC-2 (-404 forwarded + fresh req_pq_multi resPQ OK): errCount=%d route=%q", stDC2.H2Errors, stDC2.ActiveRoute)

	// 2. CHAT DC+2: 1st conn warms WS pool, wait 1.5s, 2nd conn gets instant pre-warmed WS hit!
	runChat := func() int64 {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial chat DC+2: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		wInit, eS, dS := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, 2)
		_, _ = c.Write(wInit)
		var nonce [16]byte
		_, _ = rand.Read(nonce[:])
		req := make([]byte, 44)
		binary.LittleEndian.PutUint32(req[0:4], 40)
		binary.LittleEndian.PutUint64(req[12:20], (uint64(time.Now().Unix())<<32)&^3)
		binary.LittleEndian.PutUint32(req[20:24], 20)
		binary.LittleEndian.PutUint32(req[24:28], 0xbe7e8ef1)
		copy(req[28:44], nonce[:])
		enc := make([]byte, 44)
		eS.XORKeyStream(enc, req)
		_, _ = c.Write(enc)
		dR := &cipher.StreamReader{S: dS, R: c}
		var lb [4]byte
		if _, err := io.ReadFull(dR, lb[:]); err != nil {
			t.Fatalf("chat read len: %v", err)
		}
		body := make([]byte, binary.LittleEndian.Uint32(lb[:]))
		if _, err := io.ReadFull(dR, body); err != nil {
			t.Fatalf("chat read body: %v", err)
		}
		if ctor := binary.LittleEndian.Uint32(body[20:24]); ctor != 0x05162463 || !bytes.Equal(body[24:40], nonce[:]) {
			t.Fatalf("chat DC+2 bad resPQ")
		}
		return time.Since(t0).Milliseconds()
	}

	coldMs := runChat()
	time.Sleep(1500 * time.Millisecond) // allow lazy pool refill goroutine to warm 2 idle sockets
	warmMs := runChat()
	t.Logf("LIVE WS POOL DC+2: cold=%dms -> pre-warmed=%dms (speedup=%.1fx)", coldMs, warmMs, float64(coldMs)/float64(max(1, warmMs)))
}

func startMockH2MediaBridge(t *testing.T, timing h2TimingConfig, handler http.HandlerFunc) (net.Conn, *Bridge, cipher.Stream, cipher.Stream, func()) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()

	br := New(nil)
	br.h2.client = srv.Client()
	br.h2.timing = timing

	sec16, _, _ := ParseSecret(GenerateSecret())
	wireInit, cltEnc, cltDec := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -2)
	parsed, ok := parseClientHandshake(wireInit, sec16)
	if !ok {
		t.Fatalf("parseClientHandshake failed")
	}
	relayInit, err := generateRelayInit(parsed.ProtoTag, -2)
	if err != nil {
		t.Fatalf("generateRelayInit: %v", err)
	}
	cctx, err := buildCryptoCtx(parsed.ClientPreIV, sec16, relayInit)
	if err != nil {
		t.Fatalf("buildCryptoCtx: %v", err)
	}

	clientSide, bridgeSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		br.bridgeH2Media(ctx, bridgeSide, srv.Listener.Addr().String(), "mock.test", cctx, parsed.ProtoTagUint)
	}()

	cleanup := func() {
		cancel()
		_ = clientSide.Close()
		_ = bridgeSide.Close()
		<-done
		srv.Close()
	}
	return clientSide, br, cltEnc, cltDec, cleanup
}

func makeEncryptedMTProtoPacket(authKeyID uint64, seq byte, payloadSize int) []byte {
	// auth_key_id(8) + msg_key(16) + 16*k encrypted body
	if payloadSize < 16 {
		payloadSize = 16
	}
	payloadSize = ((payloadSize + 15) / 16) * 16
	pkt := make([]byte, 24+payloadSize)
	binary.LittleEndian.PutUint64(pkt[0:8], authKeyID)
	pkt[8] = seq
	for i := 24; i < len(pkt); i++ {
		pkt[i] = seq
	}
	return pkt
}

func writePaddedFrame(t *testing.T, w io.Writer, enc cipher.Stream, rawBody []byte) {
	t.Helper()
	frame := make([]byte, 4+len(rawBody)+5) // 5 bytes random padding (real 0xdd client)
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(rawBody)+5))
	copy(frame[4:4+len(rawBody)], rawBody)
	copy(frame[4+len(rawBody):], []byte("PAD12"))
	enc.XORKeyStream(frame, frame)
	if _, err := w.Write(frame); err != nil {
		t.Fatalf("writePaddedFrame: %v", err)
	}
}

func readPaddedReply(t *testing.T, r io.Reader, dec cipher.Stream) []byte {
	t.Helper()
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		t.Fatalf("readPaddedReply len: %v", err)
	}
	dec.XORKeyStream(lb[:], lb[:])
	n := int(binary.LittleEndian.Uint32(lb[:]) & 0x7FFFFFFF)
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("readPaddedReply body (%d bytes): %v", n, err)
	}
	dec.XORKeyStream(buf, buf)
	// Strip 0..3 random reply padding bytes to raw 4-byte aligned MTProto payload
	return buf[:(len(buf)/4)*4]
}

func TestH2MediaReplayDrainsServerQueueImmediately(t *testing.T) {
	// Simulates real Telegram /api behavior:
	//   POST #1 (original upload.getFile) -> server replies with small 40B msgs_ack while photo sits in server queue!
	//   POST #2 (automatic 0ms replay poll) -> server flushes the queued 64KB photo chunk!
	var hits atomic.Int32
	ackReply := makeEncryptedMTProtoPacket(0xAABBCCDD11223344, 0x01, 16)
	photoChunk := makeEncryptedMTProtoPacket(0xAABBCCDD11223344, 0x02, 65536)

	timing := h2TimingConfig{
		requestTimeout:     5 * time.Second,
		replayIdleWait:     80 * time.Millisecond,
		replayOverdue:      200 * time.Millisecond,
		replayCheckTick:    20 * time.Millisecond,
		replayMaxAge:       5 * time.Second,
		replaySlotRotate:   500 * time.Millisecond,
		replayRetryBackoff: 120 * time.Millisecond,
	}

	client, br, enc, dec, cleanup := startMockH2MediaBridge(t, timing, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		switch hits.Add(1) {
		case 1:
			_, _ = w.Write(ackReply)
		case 2:
			_, _ = w.Write(photoChunk)
		default:
			// Queue now empty -> return 0 bytes
			w.WriteHeader(http.StatusOK)
		}
	})
	defer cleanup()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	start := time.Now()
	reqPkt := makeEncryptedMTProtoPacket(0xAABBCCDD11223344, 0x10, 32)
	writePaddedFrame(t, client, enc, reqPkt)

	got1 := readPaddedReply(t, client, dec)
	if !bytes.Equal(got1, ackReply) {
		t.Fatalf("reply #1 mismatch: got len %d want %d", len(got1), len(ackReply))
	}
	// WITHOUT sending a second client request, the replay loop MUST automatically flush photoChunk!
	got2 := readPaddedReply(t, client, dec)
	elapsed := time.Since(start)
	if !bytes.Equal(got2, photoChunk) {
		t.Fatalf("reply #2 (queued photo chunk) mismatch: got len %d want %d", len(got2), len(photoChunk))
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("expected immediate 0ms queue drain, took %dms", elapsed.Milliseconds())
	}
	if br.h2.replays.Load() < 1 {
		t.Fatalf("expected >=1 replay recorded, got %d", br.h2.replays.Load())
	}
}

func TestH2MediaOverdueHeaderHedgeReplay(t *testing.T) {
	// Simulates a single POST /api hanging before response headers (slow CF/TG backend worker):
	//   POST #1 blocks until cancelled
	//   POST #2 (overdue hedge replay after 120ms) returns the 32KB chunk immediately!
	var hits atomic.Int32
	chunk := makeEncryptedMTProtoPacket(0x5566778899AABBCC, 0x09, 32768)

	timing := h2TimingConfig{
		requestTimeout:     10 * time.Second,
		replayIdleWait:     100 * time.Millisecond,
		replayOverdue:      120 * time.Millisecond,
		replayCheckTick:    20 * time.Millisecond,
		replayMaxAge:       5 * time.Second,
		replaySlotRotate:   500 * time.Millisecond,
		replayRetryBackoff: 150 * time.Millisecond,
	}

	client, br, enc, dec, cleanup := startMockH2MediaBridge(t, timing, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if hits.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(chunk)
	})
	defer cleanup()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	start := time.Now()
	writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0x5566778899AABBCC, 0x20, 32))
	got := readPaddedReply(t, client, dec)
	elapsed := time.Since(start)
	if !bytes.Equal(got, chunk) {
		t.Fatalf("overdue hedge reply mismatch: got len %d want %d", len(got), len(chunk))
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("overdue hedge took too long (%dms); expected fast replay after 120ms", elapsed.Milliseconds())
	}
	if br.h2.replays.Load() < 1 {
		t.Fatalf("expected >=1 overdue hedge replay, got %d", br.h2.replays.Load())
	}
}

func TestH2MediaTransportErrorForwardedCleanly(t *testing.T) {
	t.Run("mtproto_http_status_forwarded", func(t *testing.T) {
		for _, status := range []int{403, 404, 429, 444} {
			var hits atomic.Int32
			timing := defaultH2Timing()
			client, br, enc, dec, cleanup := startMockH2MediaBridge(t, timing, func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				_, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(status)
				_, _ = w.Write([]byte("<html>error</html>"))
			})
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))

			writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0x1111222233334444, 0x30, 32))
			got := readPaddedReply(t, client, dec)
			want := int32(-status)
			if len(got) != 4 || int32(binary.LittleEndian.Uint32(got)) != want {
				cleanup()
				t.Fatalf("status %d: expected MTProto transport error %d, got %x", status, want, got)
			}
			var eofBuf [16]byte
			if n, err := client.Read(eofBuf[:]); err != io.EOF || n != 0 {
				cleanup()
				t.Fatalf("status %d: expected clean EOF after %d, got n=%d err=%v", status, want, n, err)
			}
			cleanup()
			if hits.Load() != 1 {
				t.Fatalf("status %d: expected 1 HTTP request without retry, got %d", status, hits.Load())
			}
			if br.h2.errCount.Load() != 0 {
				t.Fatalf("status %d: expected h2.errCount == 0 for MTProto transport error, got %d", status, br.h2.errCount.Load())
			}
			br.h2.mu.RLock()
			for host, st := range br.h2.preflight {
				if !st.ok {
					br.h2.mu.RUnlock()
					t.Fatalf("status %d: healthy host %s unexpectedly marked preflight ok=false", status, host)
				}
			}
			br.h2.mu.RUnlock()
			br.pool.mu.RLock()
			cd := br.pool.cooldowns["mock.test"]
			br.pool.mu.RUnlock()
			if !cd.IsZero() {
				t.Fatalf("status %d: healthy domain mock.test unexpectedly cooled down until %v", status, cd)
			}
		}
	})

	t.Run("cf_mitigated_waf_failover", func(t *testing.T) {
		timing := defaultH2Timing()
		client, br, enc, _, cleanup := startMockH2MediaBridge(t, timing, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.ReadAll(r.Body)
			w.Header().Set("cf-mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
		})
		_ = client.SetDeadline(time.Now().Add(3 * time.Second))

		writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0x1111222233334444, 0x31, 32))
		var buf [16]byte
		if n, err := client.Read(buf[:]); err == nil || n > 0 {
			cleanup()
			t.Fatalf("expected connection closed without forwarding -403 on cf-mitigated challenge, got n=%d err=%v", n, err)
		}
		cleanup()
		if br.h2.errCount.Load() < 1 {
			t.Fatalf("expected h2.errCount >= 1 on cf-mitigated WAF challenge")
		}
		br.pool.mu.RLock()
		cd := br.pool.cooldowns["mock.test"]
		br.pool.mu.RUnlock()
		if !cd.After(time.Now()) {
			t.Fatalf("expected mock.test cooled down on cf-mitigated WAF challenge, got %v", cd)
		}
	})
}

func TestH2MediaTransportErrorGracefulTCPCloseWithPipelinedBytes(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html>not found</html>"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()

	br := New(nil)
	br.h2.client = srv.Client()
	br.h2.timing = defaultH2Timing()

	sec16, _, _ := ParseSecret(GenerateSecret())
	wireInit, cltEnc, cltDec := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -2)
	parsed, ok := parseClientHandshake(wireInit, sec16)
	if !ok {
		t.Fatalf("parseClientHandshake failed")
	}
	relayInit, err := generateRelayInit(parsed.ProtoTag, -2)
	if err != nil {
		t.Fatalf("generateRelayInit: %v", err)
	}
	cctx, err := buildCryptoCtx(parsed.ClientPreIV, sec16, relayInit)
	if err != nil {
		t.Fatalf("buildCryptoCtx: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	host := strings.TrimPrefix(srv.URL, "https://")
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		var discard [handshakeLen]byte
		_, _ = io.ReadFull(conn, discard[:])
		br.bridgeH2Media(ctx, conn, host, "mock.test", cctx, parsed.ProtoTagUint)
	}()

	clt, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	defer clt.Close()
	_ = clt.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := clt.Write(wireInit); err != nil {
		t.Fatalf("write init: %v", err)
	}
	// Pipeline 3 encrypted MTProto frames back-to-back without closing write side so unread bytes
	// sit in the server TCP receive buffer when bridgeH2Media sends -404 and shuts down.
	for i := byte(1); i <= 3; i++ {
		writePaddedFrame(t, clt, cltEnc, makeEncryptedMTProtoPacket(0x2233445566778899, i, 64))
	}

	got := readPaddedReply(t, clt, cltDec)
	if len(got) != 4 || int32(binary.LittleEndian.Uint32(got)) != -404 {
		t.Fatalf("expected -404 over real TCP socket, got %x", got)
	}
	var eofBuf [16]byte
	if n, err := clt.Read(eofBuf[:]); err != io.EOF || n != 0 {
		t.Fatalf("expected clean io.EOF (no TCP RST) after -404 with pipelined bytes, got n=%d err=%v", n, err)
	}
	<-done
}

func TestTLSConfigsPinClassicX25519(t *testing.T) {
	cfg := tgBridgeTLSConfig("kws2.pclead.co.uk", []string{"h2", "http/1.1"})
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519 {
		t.Fatalf("expected classic tls.X25519 first to disable Go 1.24 PQ 2-packet ClientHello, got %v", cfg.CurvePreferences)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion TLS 1.2")
	}
}

func TestH2MediaMultiChunkAlbumDrainsWithoutBackoff(t *testing.T) {
	// Proves 4 queued 32KB chunks drain back-to-back in <150ms even when retry backoff is 2s,
	// because large (>4KB) new media chunks clear backoff while empty/small replies stop cleanly.
	var hits atomic.Int32
	chunks := [][]byte{
		makeEncryptedMTProtoPacket(0xCAFEBABE11223344, 0x01, 32768),
		makeEncryptedMTProtoPacket(0xCAFEBABE11223344, 0x02, 32768),
		makeEncryptedMTProtoPacket(0xCAFEBABE11223344, 0x03, 32768),
		makeEncryptedMTProtoPacket(0xCAFEBABE11223344, 0x04, 32768),
	}
	timing := h2TimingConfig{
		requestTimeout:     5 * time.Second,
		replayIdleWait:     1000 * time.Millisecond,
		replayOverdue:      3000 * time.Millisecond,
		replayCheckTick:    50 * time.Millisecond,
		replayMaxAge:       10 * time.Second,
		replaySlotRotate:   5 * time.Second,
		replayRetryBackoff: 2000 * time.Millisecond,
	}

	client, _, enc, dec, cleanup := startMockH2MediaBridge(t, timing, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		idx := int(hits.Add(1)) - 1
		if idx < len(chunks) {
			_, _ = w.Write(chunks[idx])
			return
		}
		w.WriteHeader(http.StatusOK) // queue drained
	})
	defer cleanup()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	start := time.Now()
	writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0xCAFEBABE11223344, 0xAA, 32))
	for i, want := range chunks {
		got := readPaddedReply(t, client, dec)
		if !bytes.Equal(got, want) {
			t.Fatalf("chunk #%d mismatch: got len %d want %d", i+1, len(got), len(want))
		}
	}
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("expected 4 queued chunks to drain without 2s backoff stalls, took %dms", elapsed.Milliseconds())
	}
}

func TestH2PostPacketRetriesOnceOnStaleReusedConn(t *testing.T) {
	var reqCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		_, _ = io.ReadAll(r.Body)
		if n == 2 {
			// Simulate Cloudflare/NAT abruptly dropping an idle reused HTTP/2/TCP connection mid-response.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0x01, 0x02, 0x03, 0x04})
	}))
	defer srv.Close()

	h2c := &h2MediaClient{
		client: srv.Client(),
		timing: defaultH2Timing(),
	}
	// Request #1 warms the keep-alive connection.
	host := strings.TrimPrefix(srv.URL, "https://")
	if got, _, err := h2c.postPacket(context.Background(), host, []byte{1, 2, 3, 4}, -1, nil, nil, nil); err != nil || len(got) != 4 {
		t.Fatalf("warm postPacket failed: err=%v len=%d", err, len(got))
	}
	// Request #2 reuses the warm connection, gets abruptly closed by server, and MUST transparently retry once!
	if got, _, err := h2c.postPacket(context.Background(), host, []byte{5, 6, 7, 8}, -1, nil, nil, nil); err != nil || len(got) != 4 {
		t.Fatalf("expected transparent 1-retry on stale reused conn to succeed: err=%v len=%d", err, len(got))
	}
	if reqCount.Load() != 3 {
		t.Fatalf("expected 3 total HTTP requests (warm + dropped reused + fresh retry), got %d", reqCount.Load())
	}
}

func TestH2PickSlotPrefersFasterAndAvoidsOriginal(t *testing.T) {
	c0 := &http.Client{}
	c1 := &http.Client{}
	c2 := &http.Client{}
	s0 := &h2TransportSlot{client: c0}
	s0.ewmaMs.Store(500)
	s1 := &h2TransportSlot{client: c1}
	s1.ewmaMs.Store(60)
	s2 := &h2TransportSlot{client: c2}
	s2.ewmaMs.Store(120)

	h := &h2MediaClient{
		client: c0,
		slots:  []*h2TransportSlot{s0, s1, s2},
	}

	// Unconstrained pick must select fastest EWMA slot (s1 @ 60ms)
	idx, got := h.pickSlot(-1)
	if idx != 1 || got != s1 {
		t.Fatalf("expected fastest slot 1 (60ms), got idx=%d", idx)
	}
	// Hedged replay avoiding original slot 1 must select next best slot 2 (120ms)
	idx2, got2 := h.pickSlot(1)
	if idx2 != 2 || got2 != s2 {
		t.Fatalf("expected replay slot 2 avoiding 1, got idx=%d", idx2)
	}
	// Heavily loaded s1 (inflight=10 -> 60 + 350 = 410) shifts traffic to s2 (120ms)
	s1.inflight.Store(10)
	idx3, _ := h.pickSlot(-1)
	if idx3 != 2 {
		t.Fatalf("expected load-balanced pick slot 2, got %d", idx3)
	}
}

func TestH2SelectHostParallelRacePicksFastest(t *testing.T) {
	mkServer := func(delay time.Duration) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					return
				}
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		return s
	}
	slowSrv := mkServer(450 * time.Millisecond)
	defer slowSrv.Close()
	fastSrv := mkServer(10 * time.Millisecond)
	defer fastSrv.Close()

	// Note: selectHost formats "kws{dc}.{d}", so verify race using direct host injection
	// via a custom RoundTripper that routes kws2.slow.test -> slowSrv and kws2.fast.test -> fastSrv.
	slowHost := strings.TrimPrefix(slowSrv.URL, "https://")
	fastHost := strings.TrimPrefix(fastSrv.URL, "https://")
	baseTr := fastSrv.Client().Transport
	routeClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			clone := req.Clone(req.Context())
			switch req.URL.Host {
			case "kws2.slow.test":
				clone.URL.Host = slowHost
			case "kws2.fast.test":
				clone.URL.Host = fastHost
			default:
				return nil, io.EOF
			}
			return baseTr.RoundTrip(clone)
		}),
	}

	h := newH2MediaClient(nil)
	h.client = routeClient
	pool := &domainPool{
		domains:   []string{"slow.test", "fast.test"},
		bestPerDC: make(map[int]string),
		cooldowns: make(map[string]time.Time),
	}
	start := time.Now()
	host, base, ok := h.selectHost(context.Background(), pool, 2)
	elapsed := time.Since(start)
	if !ok || host != "kws2.fast.test" || base != "fast.test" {
		t.Fatalf("expected parallel race to pick fast.test, got ok=%v host=%q base=%q", ok, host, base)
	}
	if elapsed > 380*time.Millisecond {
		t.Fatalf("expected parallel race to return fast without waiting for 450ms slow host, took %v", elapsed)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestH2PostPacketStaleRetrySwitchesSlot(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		_, _ = io.ReadAll(r.Body)
		if n == 2 {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0x11, 0x22, 0x33, 0x44})
	}))
	defer srv.Close()

	makeSlot := func() *h2TransportSlot {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		return &h2TransportSlot{client: &http.Client{Transport: tr}}
	}
	s0 := makeSlot()
	s0.ewmaMs.Store(50) // force slot 0 to be chosen first
	s1 := makeSlot()
	s1.ewmaMs.Store(90)

	h := &h2MediaClient{
		client: s0.client,
		slots:  []*h2TransportSlot{s0, s1},
		timing: defaultH2Timing(),
	}
	host := strings.TrimPrefix(srv.URL, "https://")
	// Warm slot 0
	if _, idx, err := h.postPacket(context.Background(), host, []byte{1, 2, 3, 4}, -1, nil, nil, nil); err != nil || idx != 0 {
		t.Fatalf("warm request expected slot 0, got idx=%d err=%v", idx, err)
	}
	// Request #2 hits dropped reused socket on slot 0 and MUST retry cleanly on slot 1!
	got, usedIdx, err := h.postPacket(context.Background(), host, []byte{5, 6, 7, 8}, -1, nil, nil, nil)
	if err != nil || len(got) != 4 || usedIdx != 1 {
		t.Fatalf("expected stale-socket retry to switch to slot 1, got usedIdx=%d len=%d err=%v", usedIdx, len(got), err)
	}
	if s0.consecErrs.Load() < 1 {
		t.Fatalf("expected failed slot 0 consecErrs >= 1, got %d", s0.consecErrs.Load())
	}
}

func TestWSFragmentedPayloadOverMaxRejected(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	w := &wsConn{conn: c1, br: bufio.NewReader(c1)}

	go func() {
		// Frame 1: non-FIN binary with wsMaxPayload bytes
		var hdr [10]byte
		hdr[0] = wsOpBinary // FIN=0
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], wsMaxPayload)
		_, _ = c2.Write(hdr[:])
		chunk := make([]byte, 64*1024)
		for rem := uint64(wsMaxPayload); rem > 0; {
			n := uint64(len(chunk))
			if rem < n {
				n = rem
			}
			if _, err := c2.Write(chunk[:n]); err != nil {
				return
			}
			rem -= n
		}
		// Frame 2: FIN continuation frame with 1 extra byte -> total wsMaxPayload+1 must be rejected!
		_, _ = c2.Write([]byte{0x80 | wsOpCont, 1, 0xAA})
	}()

	if _, err := w.RecvBinary(); err == nil || !strings.Contains(err.Error(), "fragmented") {
		t.Fatalf("expected fragmented payload overflow error, got %v", err)
	}
}

func TestBridgeSetConfigWhileStopped(t *testing.T) {
	br := New(nil)
	sec := GenerateSecret()
	br.SetConfig(Config{
		Enabled:      false,
		Port:         1449,
		Secret:       sec,
		CustomWorker: "https://my-worker.workers.dev/",
		LANEnabled:   true,
	})
	st := br.Status()
	if st.Running {
		t.Fatalf("expected stopped bridge")
	}
	if !st.LANEnabled || st.CustomWorker != "my-worker.workers.dev" || st.Secret != sec || st.Port != 1449 {
		t.Fatalf("SetConfig while stopped did not persist cleanly into Status(): %+v", st)
	}
}

func TestH2ThroughputAwarePickSlotAndRotation(t *testing.T) {
	mkSlot := func(ms, kbps int64) *h2TransportSlot {
		s := &h2TransportSlot{
			client: &http.Client{Transport: &http.Transport{}},
		}
		s.ewmaMs.Store(ms)
		s.ewmaKBps.Store(kbps)
		return s
	}

	sThrottled := mkSlot(180, 275) // fast TTFB, throttled ~2.2 Mbps
	sFast := mkSlot(260, 3500)     // slightly higher TTFB, clean ~28 Mbps
	h := &h2MediaClient{
		client: sThrottled.client,
		slots:  []*h2TransportSlot{sThrottled, sFast},
		timing: defaultH2Timing(),
	}

	if h2TransportLanes != 5 {
		t.Fatalf("expected h2TransportLanes == 5, got %d", h2TransportLanes)
	}

	// pickSlot must prefer fast-throughput slot 1 despite lower TTFB on throttled slot 0.
	idx, picked := h.pickSlot(-1)
	if idx != 1 || picked != sFast {
		t.Fatalf("expected pickSlot to prefer fast slot 1 (3500 KB/s), got idx=%d", idx)
	}

	// Must NOT rotate while inflight > 1 (concurrent streams active).
	sThrottled.inflight.Store(2)
	h.maybeRotateSlowSlot(0, sThrottled)
	if h.rotations.Load() != 0 || sThrottled.ewmaKBps.Load() != 275 {
		t.Fatalf("expected no rotation while inflight==2, rotations=%d kbps=%d", h.rotations.Load(), sThrottled.ewmaKBps.Load())
	}

	// Must rotate once inflight <= 1 when a fast sibling (>= 1200 KB/s) exists.
	sThrottled.inflight.Store(1)
	h.maybeRotateSlowSlot(0, sThrottled)
	if h.rotations.Load() != 1 || sThrottled.ewmaKBps.Load() != 0 || sThrottled.ewmaMs.Load() != 0 || sThrottled.resetSeq.Load() != 1 {
		t.Fatalf("expected throttled slot rotation reset, rotations=%d kbps=%d ms=%d resetSeq=%d",
			h.rotations.Load(), sThrottled.ewmaKBps.Load(), sThrottled.ewmaMs.Load(), sThrottled.resetSeq.Load())
	}

	// Cooldown must suppress immediate re-rotation.
	sThrottled.ewmaKBps.Store(250)
	h.maybeRotateSlowSlot(0, sThrottled)
	if h.rotations.Load() != 1 {
		t.Fatalf("expected cooldown to block immediate re-rotation, rotations=%d", h.rotations.Load())
	}

	// Solo severe throttling (< 450 KB/s) must rotate once 30s cooldown has elapsed.
	sSolo := mkSlot(200, 300)
	sSolo.inflight.Store(1)
	sSolo.lastReset.Store(time.Now().Add(-31 * time.Second).UnixNano())
	hSolo := &h2MediaClient{
		client: sSolo.client,
		slots:  []*h2TransportSlot{sSolo},
		timing: defaultH2Timing(),
	}
	hSolo.maybeRotateSlowSlot(0, sSolo)
	if hSolo.rotations.Load() != 1 || sSolo.ewmaKBps.Load() != 0 || sSolo.resetSeq.Load() != 1 {
		t.Fatalf("expected solo severe throttling (<450 KB/s) rotation after 30s, rotations=%d kbps=%d resetSeq=%d",
			hSolo.rotations.Load(), sSolo.ewmaKBps.Load(), sSolo.resetSeq.Load())
	}
}

func TestDialFastestTCPPicksWinnerAndClosesLosers(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split host port: %v", err)
	}

	var accepted atomic.Int32
	var acceptWG sync.WaitGroup
	acceptWG.Add(1)
	go func() {
		defer acceptWG.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, rerr := io.ReadFull(conn, buf); rerr == nil {
					_, _ = conn.Write(buf)
				}
			}(c)
		}
	}()

	// 1. Loopback host automatically uses single-attempt fast path.
	c1, err := dialFastestTCP(context.Background(), nil, "", "127.0.0.1", port, 6, 0, time.Second, 64*1024)
	if err != nil {
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("loopback single dial failed: %v", err)
	}
	_ = c1.SetDeadline(time.Now().Add(time.Second))
	if _, err := c1.Write([]byte("PING")); err != nil {
		_ = c1.Close()
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("write c1: %v", err)
	}
	var echo [4]byte
	if _, err := io.ReadFull(c1, echo[:]); err != nil || string(echo[:]) != "PING" {
		_ = c1.Close()
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("echo c1 failed: got=%q err=%v", string(echo[:]), err)
	}
	_ = c1.Close()

	// 2. Passing forceIP exercises the full multi-way parallel race, cancellation & loser cleanup.
	c2, err := dialFastestTCP(context.Background(), nil, "127.0.0.1", "cf.example", port, 4, 0, time.Second, 64*1024)
	if err != nil {
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("parallel race dial failed: %v", err)
	}
	_ = c2.SetDeadline(time.Now().Add(time.Second))
	if _, err := c2.Write([]byte("RACE")); err != nil {
		_ = c2.Close()
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("write c2: %v", err)
	}
	if _, err := io.ReadFull(c2, echo[:]); err != nil || string(echo[:]) != "RACE" {
		_ = c2.Close()
		_ = ln.Close()
		acceptWG.Wait()
		t.Fatalf("echo c2 failed: got=%q err=%v", string(echo[:]), err)
	}
	_ = c2.Close()

	_ = ln.Close()
	acceptWG.Wait()
	if accepted.Load() < 2 {
		t.Fatalf("expected >= 2 accepted connections, got %d", accepted.Load())
	}

	// 3. Closed port returns error cleanly across parallel race.
	if c3, err := dialFastestTCP(context.Background(), nil, "127.0.0.1", "cf.example", port, 3, 0, 500*time.Millisecond, 0); err == nil {
		_ = c3.Close()
		t.Fatalf("expected dial error on closed port")
	}
}

func TestH2FreshDialErrorRetriesOnDifferentSlot(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0x11, 0x22, 0x33, 0x44})
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	var s0Hits atomic.Int32
	s0 := &h2TransportSlot{
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				s0Hits.Add(1)
				return nil, errors.New("dial tcp4: i/o timeout")
			}),
		},
	}
	s0.ewmaMs.Store(50) // force slot 0 first

	s1Tr := srv.Client().Transport.(*http.Transport).Clone()
	s1 := &h2TransportSlot{client: &http.Client{Transport: s1Tr}}
	s1.ewmaMs.Store(100)

	h := &h2MediaClient{
		client: s0.client,
		slots:  []*h2TransportSlot{s0, s1},
		timing: defaultH2Timing(),
	}

	var slotMu sync.Mutex
	var slotEvents []int
	host := strings.TrimPrefix(srv.URL, "https://")
	got, usedIdx, err := h.postPacket(context.Background(), host, []byte{1, 2, 3, 4}, -1, func(idx int) {
		slotMu.Lock()
		slotEvents = append(slotEvents, idx)
		slotMu.Unlock()
	}, nil, nil)
	if err != nil {
		t.Fatalf("expected fresh dial error to retry on slot 1, got err=%v", err)
	}
	if usedIdx != 1 || !bytes.Equal(got, []byte{0x11, 0x22, 0x33, 0x44}) {
		t.Fatalf("unexpected retry result: usedIdx=%d len=%d", usedIdx, len(got))
	}
	if s0Hits.Load() != 1 || s0.consecErrs.Load() != 1 || s0.resetSeq.Load() != 1 {
		t.Fatalf("expected slot 0 failure recorded (hits=%d errs=%d resetSeq=%d)", s0Hits.Load(), s0.consecErrs.Load(), s0.resetSeq.Load())
	}
	if s0.inflight.Load() != 0 || s1.inflight.Load() != 0 {
		t.Fatalf("inflight accounting leaked: s0=%d s1=%d", s0.inflight.Load(), s1.inflight.Load())
	}
	if len(slotEvents) != 2 || slotEvents[0] != 0 || slotEvents[1] != 1 {
		t.Fatalf("expected onSlot sequence [0 1], got %v", slotEvents)
	}
}

func startMultiSlotMockH2MediaBridge(t *testing.T, timing h2TimingConfig, s0, s1 *h2TransportSlot, host string) (net.Conn, *Bridge, cipher.Stream, cipher.Stream, func()) {
	t.Helper()
	br := New(nil)
	br.h2.client = s0.client
	br.h2.slots = []*h2TransportSlot{s0, s1}
	br.h2.timing = timing

	sec16, _, _ := ParseSecret(GenerateSecret())
	wireInit, cltEnc, cltDec := makeClientTestInit(sec16, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}, -2)
	parsed, ok := parseClientHandshake(wireInit, sec16)
	if !ok {
		t.Fatalf("parseClientHandshake failed")
	}
	relayInit, err := generateRelayInit(parsed.ProtoTag, -2)
	if err != nil {
		t.Fatalf("generateRelayInit: %v", err)
	}
	cctx, err := buildCryptoCtx(parsed.ClientPreIV, sec16, relayInit)
	if err != nil {
		t.Fatalf("buildCryptoCtx: %v", err)
	}

	clientSide, bridgeSide := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		br.bridgeH2Media(ctx, bridgeSide, host, "mock.test", cctx, parsed.ProtoTagUint)
	}()

	cleanup := func() {
		cancel()
		_ = clientSide.Close()
		_ = bridgeSide.Close()
		<-done
	}
	return clientSide, br, cltEnc, cltDec, cleanup
}

func TestH2InFlightSlotIdxAssignedAndAvoidedByHedge(t *testing.T) {
	chunk := makeEncryptedMTProtoPacket(0x1234567890ABCDEF, 0x07, 32768)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(chunk)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	var s0Hits, s1Hits atomic.Int32
	s0Tr := srv.Client().Transport.(*http.Transport).Clone()
	s0 := &h2TransportSlot{
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				s0Hits.Add(1)
				// Ensure WroteRequest already ran so original is genuinely in-flight on slot 0.
				if tr := httptrace.ContextClientTrace(req.Context()); tr != nil && tr.WroteRequest != nil {
					tr.WroteRequest(httptrace.WroteRequestInfo{})
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		},
	}
	s0.ewmaMs.Store(50)
	_ = s0Tr

	s1Tr := srv.Client().Transport.(*http.Transport).Clone()
	s1 := &h2TransportSlot{
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				s1Hits.Add(1)
				return s1Tr.RoundTrip(req)
			}),
		},
	}
	s1.ewmaMs.Store(100)

	timing := h2TimingConfig{
		requestTimeout:     5 * time.Second,
		bodyStallTimeout:   2 * time.Second,
		replayIdleWait:     80 * time.Millisecond,
		replayOverdue:      100 * time.Millisecond,
		replayCheckTick:    20 * time.Millisecond,
		replayMaxAge:       5 * time.Second,
		replaySlotRotate:   500 * time.Millisecond,
		replayRetryBackoff: 150 * time.Millisecond,
	}

	host := strings.TrimPrefix(srv.URL, "https://")
	client, br, enc, dec, cleanup := startMultiSlotMockH2MediaBridge(t, timing, s0, s1, host)
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	start := time.Now()
	writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0x1234567890ABCDEF, 0x11, 32))
	got := readPaddedReply(t, client, dec)
	elapsed := time.Since(start)
	cleanup()

	if !bytes.Equal(got, chunk) {
		t.Fatalf("expected 32KB hedge reply from slot 1, got len=%d want=%d", len(got), len(chunk))
	}
	if s0Hits.Load() != 1 || s1Hits.Load() < 1 || br.h2.replays.Load() < 1 {
		t.Fatalf("expected hedge to avoid stalled slot 0 (s0=%d s1=%d replays=%d)", s0Hits.Load(), s1Hits.Load(), br.h2.replays.Load())
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected fast overdue hedge on slot 1, took %dms", elapsed.Milliseconds())
	}
}

func TestH2OverdueHedgeFiresBeforeWroteRequest(t *testing.T) {
	chunk := makeEncryptedMTProtoPacket(0x0FEDCBA987654321, 0x05, 32768)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(chunk)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	var s0Hits, s1Hits atomic.Int32
	s0 := &h2TransportSlot{
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				s0Hits.Add(1)
				// Intentionally do NOT invoke WroteRequest (simulating stalled TCP SYN / TLS handshake).
				<-req.Context().Done()
				return nil, req.Context().Err()
			}),
		},
	}
	s0.ewmaMs.Store(50)

	s1Tr := srv.Client().Transport.(*http.Transport).Clone()
	s1 := &h2TransportSlot{
		client: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				s1Hits.Add(1)
				return s1Tr.RoundTrip(req)
			}),
		},
	}
	s1.ewmaMs.Store(100)

	timing := h2TimingConfig{
		requestTimeout:     5 * time.Second,
		bodyStallTimeout:   2 * time.Second,
		replayIdleWait:     80 * time.Millisecond,
		replayOverdue:      100 * time.Millisecond,
		replayCheckTick:    20 * time.Millisecond,
		replayMaxAge:       5 * time.Second,
		replaySlotRotate:   500 * time.Millisecond,
		replayRetryBackoff: 150 * time.Millisecond,
	}

	host := strings.TrimPrefix(srv.URL, "https://")
	client, br, enc, dec, cleanup := startMultiSlotMockH2MediaBridge(t, timing, s0, s1, host)
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))

	start := time.Now()
	writePaddedFrame(t, client, enc, makeEncryptedMTProtoPacket(0x0FEDCBA987654321, 0x22, 32))
	got := readPaddedReply(t, client, dec)
	elapsed := time.Since(start)
	cleanup()

	if !bytes.Equal(got, chunk) {
		t.Fatalf("expected 32KB pre-send hedge reply, got len=%d want=%d", len(got), len(chunk))
	}
	if s0Hits.Load() != 1 || s1Hits.Load() < 1 || br.h2.replays.Load() < 1 {
		t.Fatalf("expected pre-send overdue hedge via startedAt (s0=%d s1=%d replays=%d)", s0Hits.Load(), s1Hits.Load(), br.h2.replays.Load())
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected pre-send overdue hedge to fire quickly, took %dms", elapsed.Milliseconds())
	}
}

func TestH2MidBodyStallAbortsAndRetriesOnBackupSlot(t *testing.T) {
	want := makeEncryptedMTProtoPacket(0x7766554433221100, 0x0A, 32768)
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(want[:4096])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
			return
		}
		_, _ = w.Write(want)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	s0 := &h2TransportSlot{client: &http.Client{Transport: srv.Client().Transport.(*http.Transport).Clone()}}
	s0.ewmaMs.Store(50)
	s1 := &h2TransportSlot{client: &http.Client{Transport: srv.Client().Transport.(*http.Transport).Clone()}}
	s1.ewmaMs.Store(100)

	timing := defaultH2Timing()
	timing.requestTimeout = 5 * time.Second
	timing.bodyStallTimeout = 150 * time.Millisecond

	h := &h2MediaClient{
		client: s0.client,
		slots:  []*h2TransportSlot{s0, s1},
		timing: timing,
	}

	var slotMu sync.Mutex
	var slotEvents []int
	start := time.Now()
	host := strings.TrimPrefix(srv.URL, "https://")
	got, usedIdx, err := h.postPacket(context.Background(), host, []byte{1, 2, 3, 4}, -1, func(idx int) {
		slotMu.Lock()
		slotEvents = append(slotEvents, idx)
		slotMu.Unlock()
	}, nil, nil)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("expected stalled body read to abort and retry on slot 1, got err=%v", err)
	}
	if !bytes.Equal(got, want) || usedIdx != 1 {
		t.Fatalf("unexpected mid-body retry result: usedIdx=%d len=%d want=%d", usedIdx, len(got), len(want))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected mid-body stall abort in ~150ms, took %dms", elapsed.Milliseconds())
	}
	if s0.consecErrs.Load() != 1 || s0.resetSeq.Load() != 1 {
		t.Fatalf("expected stalled slot 0 penalized (errs=%d resetSeq=%d)", s0.consecErrs.Load(), s0.resetSeq.Load())
	}
	if s0.inflight.Load() != 0 || s1.inflight.Load() != 0 {
		t.Fatalf("inflight accounting leaked: s0=%d s1=%d", s0.inflight.Load(), s1.inflight.Load())
	}
	if len(slotEvents) != 2 || slotEvents[0] != 0 || slotEvents[1] != 1 {
		t.Fatalf("expected onSlot sequence [0 1], got %v", slotEvents)
	}
}

func TestBridgeConcurrentStartStopNoLeak(t *testing.T) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free local port: %v", err)
	}
	freePort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	b := New(nil)
	secretA := GenerateSecret()
	secretB := GenerateSecret()

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				sec := secretA
				if (idx+j)%2 == 1 {
					sec = secretB
				}
				_, _ = b.Start(Config{Enabled: true, Port: freePort, Secret: sec})
				b.Stop()
			}
		}(i)
	}
	wg.Wait()
	b.Stop()

	if st := b.Status(); st.Running {
		t.Fatalf("expected bridge stopped after concurrent Start/Stop storm, got %+v", st)
	}
}
