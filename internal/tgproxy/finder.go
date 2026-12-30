package tgproxy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProxyEntry represents a cryptographically verified live free MTProto Fake-TLS proxy.
type ProxyEntry struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Secret      string `json:"secret"`
	Domain      string `json:"domain"`
	Country     string `json:"country"`
	PingMs      int64  `json:"ping_ms"`
	HandshakeMs int64  `json:"handshake_ms,omitempty"`
	DC2Ms       int64  `json:"dc2_ms,omitempty"`
	DC4Ms       int64  `json:"dc4_ms,omitempty"`
	DCVerified  bool   `json:"dc_verified,omitempty"`
	FakeTLS     bool   `json:"fake_tls"`
	TGLink      string `json:"tg_link"`
}

type rawMTProto struct {
	Host    string      `json:"host"`
	Port    json.Number `json:"port"`
	Secret  string      `json:"secret"`
	Country string      `json:"country"`
}

var publicSources = []string{
	"https://raw.githubusercontent.com/hookzof/socks5_list/master/tg/mtproto.json",
	"https://raw.githubusercontent.com/ALIILAPRO/MTProtoProxy/main/mtproto.txt",
	"https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt",
}

func isValidSNIDomain(d string) bool {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if len(d) < 4 || len(d) > 120 || net.ParseIP(d) != nil || d == "localhost" ||
		strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".internal") {
		return false
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return len(parts[len(parts)-1]) >= 2
}

func isPublicUnicastIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 ||
			(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) ||
			v4[0] >= 240 {
			return false
		}
	}
	return true
}

func resolvePublicProxyIP(ctx context.Context, host string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".internal") {
		return "", errors.New("blocked local proxy host")
	}
	if ip := net.ParseIP(h); ip != nil {
		if !isPublicUnicastIP(ip) {
			return "", fmt.Errorf("blocked non-public proxy IP %s", ip)
		}
		return ip.String(), nil
	}
	if !isValidSNIDomain(h) {
		return "", fmt.Errorf("invalid proxy host %q", host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no proxy IP resolved")
		}
		return "", err
	}
	for _, a := range addrs {
		if !isPublicUnicastIP(a.IP) {
			return "", fmt.Errorf("blocked non-public resolved proxy IP %s", a.IP)
		}
	}
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return addrs[0].IP.String(), nil
}

// FindLiveProxies downloads public free MTProto proxies and performs a REAL end-to-end
// MTProto Fake-TLS + Obfuscated2 (0xdddddddd) + req_pq_multi -> resPQ probe against
// Telegram DC2 and DC4, so dead backends and slow/throttled front-end relays are filtered out.
func FindLiveProxies(ctx context.Context, maxResults int) ([]ProxyEntry, error) {
	if maxResults <= 0 {
		maxResults = 10
	}

	candidates := make([]ProxyEntry, 0, 200)
	seenSecret := make(map[string]struct{})
	seenHostPort := make(map[string]struct{})
	var candMu sync.Mutex

	addCand := func(host string, port int, secret, country string) {
		host = strings.TrimSpace(host)
		secret = strings.ToLower(strings.TrimSpace(secret))
		if host == "" || port <= 0 || port > 65535 || len(secret) < 36 {
			return
		}
		// Only accept real Fake-TLS ("ee" + 16-byte key + SNI domain) secrets — most reliable in RF
		if !strings.HasPrefix(secret, "ee") {
			return
		}
		rawSec, err := hex.DecodeString(secret)
		if err != nil || len(rawSec) < 18 {
			return
		}
		dom := strings.ToLower(strings.TrimSpace(string(rawSec[17:])))
		if !isValidSNIDomain(dom) {
			return
		}
		if ip := net.ParseIP(host); ip != nil && !isPublicUnicastIP(ip) {
			return
		}
		lowHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if lowHost == "localhost" || strings.HasSuffix(lowHost, ".local") || strings.HasSuffix(lowHost, ".lan") || strings.HasSuffix(lowHost, ".internal") {
			return
		}
		// Deduplicate by 16-byte secret key so multi-domain clones of the same owner
		// (e.g. freeconnect.lol / ultraproxy.shop / nyakawai.shop sharing eeec15a78c...) never flood the top!
		secKey := secret[:34]
		hpKey := fmt.Sprintf("%s:%d", host, port)
		candMu.Lock()
		defer candMu.Unlock()
		if _, ok := seenSecret[secKey]; ok {
			return
		}
		if _, ok := seenHostPort[hpKey]; ok {
			return
		}
		seenSecret[secKey] = struct{}{}
		seenHostPort[hpKey] = struct{}{}
		candidates = append(candidates, ProxyEntry{
			Host:    host,
			Port:    port,
			Secret:  secret,
			Domain:  dom,
			Country: country,
			FakeTLS: true,
		})
	}

	// Fetch all public proxy lists concurrently with a 10s timeout and HTTPS-only bounded redirects.
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("blocked proxy list redirect")
			}
			return nil
		},
	}
	var srcWG sync.WaitGroup
	for _, src := range publicSources {
		srcWG.Add(1)
		go func(srcURL string) {
			defer srcWG.Done()
			reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, srcURL, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || len(body) == 0 {
				return
			}

			if strings.HasSuffix(srcURL, ".json") {
				var list []rawMTProto
				dec := json.NewDecoder(strings.NewReader(string(body)))
				dec.UseNumber()
				if err := dec.Decode(&list); err == nil {
					for _, item := range list {
						p, _ := strconv.Atoi(item.Port.String())
						addCand(item.Host, p, item.Secret, item.Country)
					}
				}
			} else {
				for _, line := range strings.Split(string(body), "\n") {
					line = strings.TrimSpace(line)
					if !strings.Contains(line, "server=") || !strings.Contains(line, "secret=") {
						continue
					}
					// Handle lines with extra text before https://t.me/proxy?... or tg://proxy?...
					if idx := strings.Index(line, "tg://proxy?"); idx >= 0 {
						line = line[idx:]
					} else if idx := strings.Index(line, "https://t.me/proxy?"); idx >= 0 {
						line = line[idx:]
					}
					if sp := strings.IndexAny(line, " \t"); sp > 0 {
						line = line[:sp]
					}
					u, err := url.Parse(line)
					if err != nil {
						continue
					}
					q := u.Query()
					p, _ := strconv.Atoi(q.Get("port"))
					addCand(q.Get("server"), p, q.Get("secret"), "")
				}
			}
		}(src)
	}
	srcWG.Wait()

	if len(candidates) == 0 {
		return nil, fmt.Errorf("не удалось загрузить список MTProto Fake-TLS прокси")
	}

	if len(candidates) > 120 {
		candidates = candidates[:120]
	}

	// Stage 1: End-to-end Fake-TLS + Obfuscated2 + req_pq_multi -> resPQ against Telegram DC2.
	var mu sync.Mutex
	var stage1 []ProxyEntry
	seenIP := make(map[string]struct{})
	var wg sync.WaitGroup
	sem := make(chan struct{}, 28)

	for _, cand := range candidates {
		wg.Add(1)
		go func(e ProxyEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			hsMs, dc2Ms, remoteIP, err := probeMTProtoDC(ctx, e.Host, e.Port, e.Secret, 2)
			if err != nil {
				return
			}
			e.HandshakeMs = hsMs
			e.DC2Ms = dc2Ms
			e.PingMs = dc2Ms
			e.TGLink = fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s",
				url.QueryEscape(e.Host), e.Port, url.QueryEscape(e.Secret))

			mu.Lock()
			if remoteIP != "" {
				if _, dup := seenIP[remoteIP]; dup {
					mu.Unlock()
					return
				}
				seenIP[remoteIP] = struct{}{}
			}
			stage1 = append(stage1, e)
			mu.Unlock()
		}(cand)
	}
	wg.Wait()

	sort.Slice(stage1, func(i, j int) bool {
		return stage1[i].DC2Ms < stage1[j].DC2Ms
	})

	// Stage 2: Verify top DC2 survivors against Telegram DC4 (primary media DC for photos/videos).
	stage2Limit := maxResults * 2
	if stage2Limit < 16 {
		stage2Limit = 16
	}
	if stage2Limit > len(stage1) {
		stage2Limit = len(stage1)
	}

	results := stage1[:stage2Limit]
	var wg2 sync.WaitGroup
	sem2 := make(chan struct{}, 16)
	for i := range results {
		wg2.Add(1)
		go func(idx int) {
			defer wg2.Done()
			sem2 <- struct{}{}
			defer func() { <-sem2 }()

			e := &results[idx]
			_, dc4Ms, _, err := probeMTProtoDC(ctx, e.Host, e.Port, e.Secret, 4)
			if err != nil {
				return
			}
			e.DC4Ms = dc4Ms
			e.DCVerified = true
			if dc4Ms > e.DC2Ms {
				e.PingMs = dc4Ms
			} else {
				e.PingMs = e.DC2Ms
			}
		}(i)
	}
	wg2.Wait()

	// Rank DC2+DC4 verified relays strictly ahead of DC2-only, then by end-to-end RTT ascending.
	sort.Slice(results, func(i, j int) bool {
		if results[i].DCVerified != results[j].DCVerified {
			return results[i].DCVerified
		}
		return results[i].PingMs < results[j].PingMs
	})
	if len(results) > maxResults {
		results = results[:maxResults]
	}
	return results, nil
}

// performFakeTLSHandshake sends a signed Fake-TLS ClientHello and cryptographically verifies
// the proxy's 3-record HMAC-SHA256 ServerHello response. Returns pure handshake RTT (ms).
func performFakeTLSHandshake(conn net.Conn, key []byte, sniDomain string) (int64, error) {
	hello, clientRandom, err := buildFakeTLSClientHello(key, sniDomain)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	if _, err := conn.Write(hello); err != nil {
		return 0, err
	}

	// Valid MTProto Fake-TLS proxy responds with 3 TLS records in sequence:
	// 1. ServerHello (0x16 0x03 0x03 ...)
	// 2. ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01)
	// 3. ApplicationData (0x17 0x03 0x03 ...) — fake cert/encrypted extensions
	var fullResp bytes.Buffer
	recTypes := [3]byte{0x16, 0x14, 0x17}
	var serverHelloOffset, serverRandomOffset int
	for i := 0; i < 3; i++ {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return 0, fmt.Errorf("read record %d hdr: %w", i, err)
		}
		if hdr[0] != recTypes[i] || hdr[1] != 0x03 {
			return 0, fmt.Errorf("unexpected tls record %d type 0x%x", i, hdr[0])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > 16384 {
			return 0, fmt.Errorf("invalid record %d len %d", i, recLen)
		}
		body := make([]byte, recLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return 0, fmt.Errorf("read record %d body: %w", i, err)
		}
		if i == 0 {
			serverHelloOffset = fullResp.Len()
			// Record hdr(5) + HandshakeType(1=0x02) + Len(3) + Version(2) => ServerRandom at +11
			if recLen < 38 || body[0] != 0x02 {
				return 0, errors.New("not a ServerHello")
			}
			serverRandomOffset = serverHelloOffset + 5 + 6
		}
		fullResp.Write(hdr)
		fullResp.Write(body)
	}

	raw := fullResp.Bytes()
	if serverRandomOffset+32 > len(raw) {
		return 0, errors.New("truncated ServerHello random")
	}

	serverRandom := append([]byte(nil), raw[serverRandomOffset:serverRandomOffset+32]...)
	zeroed := append([]byte(nil), raw...)
	for i := 0; i < 32; i++ {
		zeroed[serverRandomOffset+i] = 0
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(clientRandom)
	mac.Write(zeroed)
	expected := mac.Sum(nil)

	if !hmac.Equal(serverRandom, expected) {
		return 0, errors.New("fake-tls HMAC verification failed (wrong secret or decoy server)")
	}

	return time.Since(start).Milliseconds(), nil
}

// fakeTLSConn wraps a net.Conn after Fake-TLS handshake completion into TLS ApplicationData
// records, prepending the TLS 1.3 compatibility ChangeCipherSpec record on the first Write.
type fakeTLSConn struct {
	conn    net.Conn
	sentCCS bool
	readBuf []byte
}

func (c *fakeTLSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var buf bytes.Buffer
	if !c.sentCCS {
		buf.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
		c.sentCCS = true
	}
	rem := p
	for len(rem) > 0 {
		chunk := rem
		if len(chunk) > 16384 {
			chunk = chunk[:16384]
		}
		var hdr [5]byte
		hdr[0] = 0x17
		hdr[1] = 0x03
		hdr[2] = 0x03
		binary.BigEndian.PutUint16(hdr[3:5], uint16(len(chunk)))
		buf.Write(hdr[:])
		buf.Write(chunk)
		rem = rem[len(chunk):]
	}
	if _, err := c.conn.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *fakeTLSConn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
			return 0, err
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen > 32768 {
			return 0, fmt.Errorf("invalid fake-tls record length %d", recLen)
		}
		body := make([]byte, recLen)
		if recLen > 0 {
			if _, err := io.ReadFull(c.conn, body); err != nil {
				return 0, err
			}
		}
		switch hdr[0] {
		case 0x14: // ChangeCipherSpec: skip
			continue
		case 0x15: // TLS Alert
			return 0, errors.New("fake-tls received TLS alert")
		case 0x17: // ApplicationData
			if recLen == 0 {
				continue
			}
			n := copy(p, body)
			if n < len(body) {
				c.readBuf = append(c.readBuf[:0], body[n:]...)
			}
			return n, nil
		default:
			return 0, fmt.Errorf("unexpected fake-tls record type 0x%x", hdr[0])
		}
	}
}

func buildObfuscated2Init(secretKey []byte, dcID int16) ([]byte, cipher.Stream, cipher.Stream, error) {
	if len(secretKey) != 16 {
		return nil, nil, nil, errors.New("obfuscated2 secret key must be 16 bytes")
	}
	var initBuf [64]byte
	for {
		if _, err := rand.Read(initBuf[:]); err != nil {
			return nil, nil, nil, err
		}
		if initBuf[0] == 0xef {
			continue
		}
		p0 := binary.LittleEndian.Uint32(initBuf[0:4])
		switch p0 {
		case 0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0x02010316, 0xdddddddd, 0xeeeeeeee:
			continue
		}
		if binary.LittleEndian.Uint32(initBuf[4:8]) == 0 {
			continue
		}
		break
	}

	// Padded Intermediate transport tag + signed 16-bit target DC ID.
	initBuf[56] = 0xdd
	initBuf[57] = 0xdd
	initBuf[58] = 0xdd
	initBuf[59] = 0xdd
	binary.LittleEndian.PutUint16(initBuf[60:62], uint16(dcID))

	encHash := sha256.New()
	encHash.Write(initBuf[8:40])
	encHash.Write(secretKey)
	encKey := encHash.Sum(nil)
	encIV := initBuf[40:56]

	var rev [48]byte
	for i := 0; i < 48; i++ {
		rev[i] = initBuf[55-i]
	}
	decHash := sha256.New()
	decHash.Write(rev[0:32])
	decHash.Write(secretKey)
	decKey := decHash.Sum(nil)
	decIV := rev[32:48]

	encBlock, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, nil, err
	}
	decBlock, err := aes.NewCipher(decKey)
	if err != nil {
		return nil, nil, nil, err
	}
	encStream := cipher.NewCTR(encBlock, encIV)
	decStream := cipher.NewCTR(decBlock, decIV)

	// Advance encStream over all 64 bytes; transmit plain[0:56] || encrypted[56:64].
	var encrypted [64]byte
	encStream.XORKeyStream(encrypted[:], initBuf[:])

	wireInit := make([]byte, 64)
	copy(wireInit[0:56], initBuf[0:56])
	copy(wireInit[56:64], encrypted[56:64])
	return wireInit, encStream, decStream, nil
}

// buildReqPQMultiFrame encodes a 44-byte Padded Intermediate MTProto unencrypted req_pq_multi#be7e8ef1 frame.
func buildReqPQMultiFrame(msgID uint64, nonce []byte) []byte {
	frame := make([]byte, 44)
	binary.LittleEndian.PutUint32(frame[0:4], 40) // payload length (0 padding bytes)
	// [4:12] auth_key_id = 0
	binary.LittleEndian.PutUint64(frame[12:20], msgID&^3)
	binary.LittleEndian.PutUint32(frame[20:24], 20)         // message_data_length
	binary.LittleEndian.PutUint32(frame[24:28], 0xbe7e8ef1) // req_pq_multi#be7e8ef1
	copy(frame[28:44], nonce[:16])
	return frame
}

func readAndVerifyResPQ(r io.Reader, expectedNonce []byte) error {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return fmt.Errorf("read resPQ len: %w", err)
	}
	frameLen := binary.LittleEndian.Uint32(lenBuf[:])
	if frameLen == 4 {
		var codeBuf [4]byte
		if _, err := io.ReadFull(r, codeBuf[:]); err != nil {
			return fmt.Errorf("read mtproto error code: %w", err)
		}
		code := int32(binary.LittleEndian.Uint32(codeBuf[:]))
		return fmt.Errorf("mtproto transport error %d", code)
	}
	if frameLen < 40 || frameLen > 4096 {
		return fmt.Errorf("invalid resPQ frame len %d", frameLen)
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(r, frame); err != nil {
		return fmt.Errorf("read resPQ body: %w", err)
	}
	if binary.LittleEndian.Uint64(frame[0:8]) != 0 {
		return errors.New("resPQ auth_key_id != 0")
	}
	msgLen := binary.LittleEndian.Uint32(frame[16:20])
	if msgLen < 40 || uint64(20)+uint64(msgLen) > uint64(frameLen) {
		return fmt.Errorf("invalid resPQ message_data_length %d (frame %d)", msgLen, frameLen)
	}
	if binary.LittleEndian.Uint32(frame[20:24]) != 0x05162463 {
		return fmt.Errorf("unexpected constructor 0x%08x (want resPQ 0x05162463)", binary.LittleEndian.Uint32(frame[20:24]))
	}
	if !bytes.Equal(frame[24:40], expectedNonce[:16]) {
		return errors.New("resPQ nonce mismatch")
	}
	return nil
}

// probeMTProtoDC performs Fake-TLS HMAC verification followed by an encrypted Obfuscated2
// MTProto req_pq_multi -> resPQ round-trip all the way to the specified Telegram DC.
// It runs a 2nd steady-state ping on the established tunnel to report true Telegram RTT.
func probeMTProtoDC(ctx context.Context, host string, port int, hexSecret string, dcID int16) (int64, int64, string, error) {
	return probeMTProtoDCWithOpts(ctx, host, port, hexSecret, dcID, false)
}

func probeMTProtoDCWithOpts(ctx context.Context, host string, port int, hexSecret string, dcID int16, allowLoopbackForTest bool) (int64, int64, string, error) {
	secBytes, err := hex.DecodeString(hexSecret)
	if err != nil || len(secBytes) < 18 || secBytes[0] != 0xee {
		return 0, 0, "", errors.New("invalid ee secret")
	}
	key := secBytes[1:17]
	sniDomain := strings.ToLower(strings.TrimSpace(string(secBytes[17:])))
	if !isValidSNIDomain(sniDomain) {
		return 0, 0, "", errors.New("invalid fake-tls sni domain")
	}

	dialCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	var dialIP string
	if allowLoopbackForTest {
		ip := net.ParseIP(strings.TrimSpace(host))
		if ip == nil || !ip.IsLoopback() {
			return 0, 0, "", errors.New("test loopback mode only accepts loopback IP")
		}
		dialIP = ip.String()
	} else {
		var rerr error
		dialIP, rerr = resolvePublicProxyIP(dialCtx, host)
		if rerr != nil {
			return 0, 0, "", rerr
		}
	}
	conn, err := (&net.Dialer{Timeout: 1800 * time.Millisecond}).DialContext(
		dialCtx, "tcp", net.JoinHostPort(dialIP, strconv.Itoa(port)),
	)
	if err != nil {
		return 0, 0, "", err
	}
	defer conn.Close()

	// Cancel blocked reads/writes promptly if parent context expires.
	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopWatch()

	remoteIP := ""
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		remoteIP = ta.IP.String()
	}

	_ = conn.SetDeadline(time.Now().Add(2400 * time.Millisecond))
	handshakeMs, err := performFakeTLSHandshake(conn, key, sniDomain)
	if err != nil {
		return 0, 0, remoteIP, err
	}

	wireInit, encStream, decStream, err := buildObfuscated2Init(key, dcID)
	if err != nil {
		return handshakeMs, 0, remoteIP, err
	}

	var nonce1 [16]byte
	if _, err := rand.Read(nonce1[:]); err != nil {
		return handshakeMs, 0, remoteIP, err
	}
	msgID1 := uint64(time.Now().Unix()) << 32
	frame1 := buildReqPQMultiFrame(msgID1, nonce1[:])
	encFrame1 := make([]byte, len(frame1))
	encStream.XORKeyStream(encFrame1, frame1)

	firstPayload := make([]byte, len(wireInit)+len(encFrame1))
	copy(firstPayload, wireInit)
	copy(firstPayload[len(wireInit):], encFrame1)

	tlsConn := &fakeTLSConn{conn: conn}
	decReader := cipher.StreamReader{S: decStream, R: tlsConn}

	_ = conn.SetDeadline(time.Now().Add(2600 * time.Millisecond))
	t1 := time.Now()
	if _, err := tlsConn.Write(firstPayload); err != nil {
		return handshakeMs, 0, remoteIP, fmt.Errorf("write req_pq_multi #1: %w", err)
	}
	if err := readAndVerifyResPQ(decReader, nonce1[:]); err != nil {
		return handshakeMs, 0, remoteIP, err
	}
	coldRTT := time.Since(t1).Milliseconds()
	if coldRTT < 1 {
		coldRTT = 1
	}

	// Steady-state 2nd ping on the warm tunnel matches Telegram Desktop's live ping measurement.
	var nonce2 [16]byte
	if _, err := rand.Read(nonce2[:]); err != nil {
		return handshakeMs, coldRTT, remoteIP, nil
	}
	frame2 := buildReqPQMultiFrame(msgID1+4, nonce2[:])
	encFrame2 := make([]byte, len(frame2))
	encStream.XORKeyStream(encFrame2, frame2)

	_ = conn.SetDeadline(time.Now().Add(2200 * time.Millisecond))
	t2 := time.Now()
	if _, err := tlsConn.Write(encFrame2); err != nil {
		return handshakeMs, coldRTT, remoteIP, nil
	}
	if err := readAndVerifyResPQ(decReader, nonce2[:]); err != nil {
		return handshakeMs, coldRTT, remoteIP, nil
	}
	steadyRTT := time.Since(t2).Milliseconds()
	if steadyRTT < 1 {
		steadyRTT = 1
	}
	return handshakeMs, steadyRTT, remoteIP, nil
}

// buildFakeTLSClientHello constructs a 517-byte TLS 1.3 ClientHello signed with the MTProto Fake-TLS HMAC.
func buildFakeTLSClientHello(key []byte, sni string) ([]byte, []byte, error) {
	sessionID := make([]byte, 32)
	_, _ = rand.Read(sessionID)
	x25519Key := make([]byte, 32)
	_, _ = rand.Read(x25519Key)

	var exts bytes.Buffer
	writeExt := func(extType uint16, data []byte) {
		var h [4]byte
		binary.BigEndian.PutUint16(h[0:2], extType)
		binary.BigEndian.PutUint16(h[2:4], uint16(len(data)))
		exts.Write(h[:])
		exts.Write(data)
	}

	// SNI extension (0x0000)
	var sniBuf bytes.Buffer
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], uint16(len(sni)+3))
	sniBuf.Write(b2[:])
	sniBuf.WriteByte(0x00)
	binary.BigEndian.PutUint16(b2[:], uint16(len(sni)))
	sniBuf.Write(b2[:])
	sniBuf.WriteString(sni)
	writeExt(0x0000, sniBuf.Bytes())

	// Supported Versions (0x002b): TLS 1.3, TLS 1.2
	writeExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	// Supported Groups (0x000a): X25519, secp256r1
	writeExt(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	// Key Share (0x0033): X25519
	var ks bytes.Buffer
	ks.Write([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20})
	ks.Write(x25519Key)
	writeExt(0x0033, ks.Bytes())
	// Signature Algorithms (0x000d)
	writeExt(0x000d, []byte{0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03})
	// ALPN (0x0010): h2, http/1.1
	writeExt(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})

	// Build handshake body without padding first to calculate exact padding needed for 517-byte total record!
	cipherSuites := []byte{
		0x00, 0x08,
		0x13, 0x01, // TLS_AES_128_GCM_SHA256
		0x13, 0x02, // TLS_AES_256_GCM_SHA384
		0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
		0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	}

	// Fixed sizes:
	// Record header: 5
	// Handshake header: 4
	// Version(2) + Random(32) + SessIDLen(1) + SessID(32) + CipherSuites(10) + Comp(2) + ExtTotalLen(2) = 81
	// Base total without extensions = 5 + 4 + 81 = 90
	baseLen := 90 + exts.Len()
	if baseLen+4 <= 517 {
		padLen := 517 - baseLen - 4
		writeExt(0x0015, make([]byte, padLen))
	}

	var hsBody bytes.Buffer
	hsBody.Write([]byte{0x03, 0x03}) // TLS 1.2 legacy version
	randomOffsetInBody := hsBody.Len()
	hsBody.Write(make([]byte, 32)) // zeroed Random placeholder for HMAC
	hsBody.WriteByte(32)
	hsBody.Write(sessionID)
	hsBody.Write(cipherSuites)
	hsBody.Write([]byte{0x01, 0x00}) // null compression
	binary.BigEndian.PutUint16(b2[:], uint16(exts.Len()))
	hsBody.Write(b2[:])
	hsBody.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsl := hsBody.Len()
	hs.Write([]byte{byte(hsl >> 16), byte(hsl >> 8), byte(hsl)})
	hs.Write(hsBody.Bytes())

	var pkt bytes.Buffer
	pkt.Write([]byte{0x16, 0x03, 0x01})
	binary.BigEndian.PutUint16(b2[:], uint16(hs.Len()))
	pkt.Write(b2[:])
	pkt.Write(hs.Bytes())

	raw := pkt.Bytes()
	// Compute Fake-TLS HMAC-SHA256(key, fullClientHelloWithZeroRandom)
	mac := hmac.New(sha256.New, key)
	mac.Write(raw)
	digest := mac.Sum(nil)

	// XOR last 4 bytes with current Unix timestamp (little-endian uint32 per MTProxy Fake-TLS spec)
	ts := uint32(time.Now().Unix())
	var tsBytes [4]byte
	binary.LittleEndian.PutUint32(tsBytes[:], ts)
	for i := 0; i < 4; i++ {
		digest[28+i] ^= tsBytes[i]
	}

	randomPos := 5 + 4 + randomOffsetInBody
	copy(raw[randomPos:randomPos+32], digest)
	clientRandom := append([]byte(nil), digest...)
	return raw, clientRandom, nil
}
