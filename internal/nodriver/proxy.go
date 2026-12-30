package nodriver

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultListenAddr is the loopback address for Kordon's user-space zero-driver TCP-split proxy.
// Strictly loopback-only (never 0.0.0.0) so LAN hosts cannot use it.
const DefaultListenAddr = "127.0.0.1:10808"

// desyncMode represents one pure user-space DPI bypass strategy used by the zero-driver proxy.
type desyncMode uint8

const (
	modeTLSRecSplit   desyncMode = 0 // Primary: RFC-valid 2-record TLS Handshake fragmentation across SNI + TCP split
	modeOOBSplit      desyncMode = 1 // ByeDPI-style Winsock MSG_OOB (TCP Urgent byte) inside SNI + TCP split
	modeTLSRecOOB     desyncMode = 2 // Combined TLS record fragmentation + Winsock MSG_OOB
	modePlainTCPSplit desyncMode = 3 // Classic 3-chunk TCP ClientHello split fallback
	desyncModeCount   desyncMode = 4
)

func (m desyncMode) String() string {
	switch m {
	case modeTLSRecSplit:
		return "tls_record_split"
	case modeOOBSplit:
		return "oob_split"
	case modeTLSRecOOB:
		return "tls_record_oob"
	default:
		return "tcp_split"
	}
}

const (
	maxCachedHostModes    = 1024
	maxProxyConns         = 256
	proxyIdleReadTimeout  = 5 * time.Minute
	proxyHalfCloseTimeout = 30 * time.Second
)

var allowedConnectPorts = map[string]bool{
	"80":   true,
	"443":  true,
	"2053": true,
	"2083": true,
	"2087": true,
	"2096": true,
	"5222": true,
	"5223": true,
	"8080": true,
	"8443": true,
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

func isHopByHopHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

// Proxy implements a pure user-space HTTP/HTTPS CONNECT proxy with ByeDPI-grade techniques:
// TLS record fragmentation (RFC 5246/8446), Winsock MSG_OOB (TCP Urgent byte), TCP segmentation,
// and transparent per-host auto-escalation on early DPI reset/timeout — requiring ZERO kernel drivers
// (no WinDivert64.sys), completely invisible to strict kernel anti-cheats like FACEIT AC and Riot Vanguard.
type Proxy struct {
	mu           sync.Mutex
	ln           net.Listener
	listenAddr   string
	running      bool
	excludeSet   map[string]struct{}
	excludeCIDRs []*net.IPNet
	hostModes    map[string]desyncMode
	dialFunc     func(ctx context.Context, network, addr string) (net.Conn, error) // test hook
	allowPrivate bool                                                              // test-only override for loopback httptest fixtures
	sem          chan struct{}
	activeConns  atomic.Int64
	handledConns atomic.Uint64
	cancel       context.CancelFunc
	wg           sync.WaitGroup
}

// StatusSnapshot reports live zero-driver fallback proxy state for Web UI & diagnostics.
type StatusSnapshot struct {
	Running      bool   `json:"running"`
	ListenAddr   string `json:"listen_addr,omitempty"`
	ActiveConns  int64  `json:"active_conns"`
	HandledConns uint64 `json:"handled_conns"`
}

// NewProxy initializes an idle zero-driver fallback proxy.
func NewProxy() *Proxy {
	return &Proxy{
		excludeSet: make(map[string]struct{}),
		hostModes:  make(map[string]desyncMode, 64),
		sem:        make(chan struct{}, maxProxyConns),
	}
}

// Start binds addr (falling back to 127.0.0.1:0 if busy) and begins serving split CONNECT/HTTP traffic.
func (p *Proxy) Start(addr string, extraExcludeDomains []string) (string, error) {
	p.mu.Lock()
	if p.running {
		cur := p.listenAddr
		p.mu.Unlock()
		return cur, nil
	}
	if strings.TrimSpace(addr) == "" {
		addr = DefaultListenAddr
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		// Fall back to any free loopback port if 10808 is occupied by another app
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			p.mu.Unlock()
			return "", fmt.Errorf("nodriver proxy listen: %w", err)
		}
	}

	excl := make(map[string]struct{}, len(extraExcludeDomains))
	var exclCIDRs []*net.IPNet
	for _, d := range extraExcludeDomains {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if norm == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(norm); err == nil {
			exclCIDRs = append(exclCIDRs, cidr)
			continue
		}
		excl[norm] = struct{}{}
	}

	ctx, cancel := context.WithCancel(context.Background())
	listenAddr := ln.Addr().String()
	p.ln = ln
	p.listenAddr = listenAddr
	p.running = true
	p.excludeSet = excl
	p.excludeCIDRs = exclCIDRs
	p.cancel = cancel
	p.wg.Add(1)
	p.mu.Unlock()

	go p.acceptLoop(ctx, ln)
	log.Printf("[nodriver] бездрайверный запасной режим запущен на %s (0 драйверов ядра — безопасно для Vanguard/FACEIT)", listenAddr)
	return listenAddr, nil
}

// Stop shuts down the proxy listener and cancels pending upstream dials cleanly.
func (p *Proxy) Stop() {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return
	}
	p.running = false
	ln := p.ln
	cancel := p.cancel
	p.ln = nil
	p.cancel = nil
	p.listenAddr = ""
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	p.wg.Wait()
	log.Printf("[nodriver] бездрайверный запасной режим остановлен")
}

// Status returns a thread-safe snapshot of the zero-driver proxy state.
func (p *Proxy) Status() StatusSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return StatusSnapshot{
		Running:      p.running,
		ListenAddr:   p.listenAddr,
		ActiveConns:  p.activeConns.Load(),
		HandledConns: p.handledConns.Load(),
	}
}

func (p *Proxy) isExcludedHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || !strings.Contains(h, ".") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return true
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if _, ok := p.excludeSet[h]; ok {
			return true
		}
		for _, cidr := range p.excludeCIDRs {
			if cidr.Contains(ip) {
				return true
			}
		}
		return false
	}
	for _, suf := range []string{".ru", ".su", ".xn--p1ai", ".local", ".lan", ".internal"} {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	for _, dom := range []string{
		"vk.com", "userapi.com", "vk-cdn.net", "yandex.com", "yandex.net", "yastatic.net",
		"steampipe.akamaized.net", "steamcontent.com", "fastly.steamstatic.com",
		"cdn1.epicgames.com", "cdn2.epicgames.com", "download.epicgames.com",
	} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for dom := range p.excludeSet {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

func (p *Proxy) acceptLoop(ctx context.Context, ln net.Listener) {
	defer p.wg.Done()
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
		if p.sem == nil {
			p.sem = make(chan struct{}, maxProxyConns)
		}
		select {
		case p.sem <- struct{}{}:
			p.wg.Add(1)
			go func(c net.Conn) {
				defer func() {
					<-p.sem
					p.wg.Done()
				}()
				p.activeConns.Add(1)
				p.handledConns.Add(1)
				defer p.activeConns.Add(-1)
				p.handleClient(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (p *Proxy) handleClient(ctx context.Context, client net.Conn) {
	defer client.Close()
	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClient()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))

	br := bufio.NewReaderSize(client, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		p.handleConnect(ctx, client, br, req.Host)
		return
	}
	p.handlePlainHTTP(ctx, client, br, req)
}

func (p *Proxy) getHostMode(host string) desyncMode {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	p.mu.Lock()
	defer p.mu.Unlock()
	if m, ok := p.hostModes[h]; ok {
		return m
	}
	return modeTLSRecSplit
}

func (p *Proxy) setHostMode(host string, m desyncMode) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hostModes == nil {
		p.hostModes = make(map[string]desyncMode, 64)
	}
	if len(p.hostModes) >= maxCachedHostModes {
		// Evict roughly half to stay bounded in RAM
		n := 0
		for k := range p.hostModes {
			delete(p.hostModes, k)
			n++
			if n >= maxCachedHostModes/2 {
				break
			}
		}
	}
	p.hostModes[h] = m
}

func (p *Proxy) resolveAndValidatePublicTarget(ctx context.Context, target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".internal") {
		return "", fmt.Errorf("blocked local destination %q", host)
	}
	if ip := net.ParseIP(h); ip != nil {
		if !isPublicUnicastIP(ip) {
			return "", fmt.Errorf("blocked non-public IP %s", ip)
		}
		return net.JoinHostPort(ip.String(), port), nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
	if err != nil || len(addrs) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return "", err
	}
	var chosen net.IP
	for _, a := range addrs {
		if !isPublicUnicastIP(a.IP) {
			return "", fmt.Errorf("blocked resolved non-public IP %s for %s", a.IP, h)
		}
		if chosen == nil && a.IP.To4() != nil {
			chosen = a.IP.To4()
		}
	}
	if chosen == nil {
		chosen = addrs[0].IP
	}
	return net.JoinHostPort(chosen.String(), port), nil
}

func (p *Proxy) dialUpstream(ctx context.Context, target string) (net.Conn, error) {
	p.mu.Lock()
	fn := p.dialFunc
	allowPriv := p.allowPrivate
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx, "tcp", target)
	}
	if !allowPriv {
		safeTarget, err := p.resolveAndValidatePublicTarget(ctx, target)
		if err != nil {
			return nil, err
		}
		target = safeTarget
	}
	return (&net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", target)
}

func (p *Proxy) handleConnect(ctx context.Context, client net.Conn, br *bufio.Reader, target string) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = "443"
		target = net.JoinHostPort(host, port)
	}
	p.mu.Lock()
	hasDialHook := p.dialFunc != nil
	allowPriv := p.allowPrivate
	p.mu.Unlock()
	if !hasDialHook && !allowPriv {
		if !allowedConnectPorts[port] {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		checkCtx, checkCancel := context.WithTimeout(ctx, 5*time.Second)
		safeTarget, verr := p.resolveAndValidatePublicTarget(checkCtx, target)
		checkCancel()
		if verr != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		target = safeTarget
	}

	// Excluded hosts (RU, LAN, Steam/Epic CDNs) pass through directly without ClientHello buffering.
	if p.isExcludedHost(host) {
		dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		up, err := p.dialUpstream(dialCtx, target)
		cancel()
		if err != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer up.Close()
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayBidirectional(ctx, client, br, up)
		return
	}

	// Establish the tunnel with the browser first so we can read its initial TLS ClientHello ONCE
	// and transparently auto-escalate across ByeDPI-grade user-space techniques (TLS record split ->
	// Winsock MSG_OOB -> TLS record split + MSG_OOB -> TCP split) if TSPU resets/drops the first attempt!
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	first, rerr := readInitialTLSRecord(client, br)
	if len(first) == 0 {
		return
	}

	// If it's not a TLS ClientHello (e.g. raw WebSocket or custom protocol), forward directly once.
	if !isTLSClientHello(first) {
		dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		up, err := p.dialUpstream(dialCtx, target)
		cancel()
		if err != nil {
			return
		}
		defer up.Close()
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		if _, err := up.Write(first); err != nil {
			return
		}
		if rerr != nil {
			return
		}
		relayBidirectional(ctx, client, br, up)
		return
	}

	startMode := p.getHostMode(host)
	var up net.Conn
	var peeked []byte
	peekBuf := make([]byte, 4096)

	for step := desyncMode(0); step < desyncModeCount; step++ {
		if ctx.Err() != nil {
			return
		}
		mode := (startMode + step) % desyncModeCount

		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		cand, derr := p.dialUpstream(dialCtx, target)
		cancel()
		if derr != nil {
			// TCP SYN itself failed (network error or IP blackhole); retrying other TLS modes won't help.
			return
		}
		if tc, ok := cand.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}

		if werr := writeClientHelloWithMode(cand, first, mode); werr != nil {
			_ = cand.Close()
			continue
		}

		// Wait briefly for the first byte(s) of ServerHello (0x16) to verify DPI didn't RST, blackhole, or send TLS Alert (0x15).
		stopCand := context.AfterFunc(ctx, func() { _ = cand.Close() })
		_ = cand.SetReadDeadline(time.Now().Add(2600 * time.Millisecond))
		n, perr := cand.Read(peekBuf)
		_ = cand.SetReadDeadline(time.Time{})
		stopCand()

		if n > 0 && peekBuf[0] == 0x16 {
			up = cand
			peeked = append([]byte(nil), peekBuf[:n]...)
			if mode != startMode {
				p.setHostMode(host, mode)
				log.Printf("[nodriver] авто-эскалация для %s: сработал режим %s (0 драйверов)", host, mode.String())
			}
			break
		}
		_ = cand.Close()
		if perr == nil || (n > 0 && peekBuf[0] == 0x15) {
			continue
		}
	}

	if up == nil {
		return
	}
	defer up.Close()

	if len(peeked) > 0 {
		if _, err := client.Write(peeked); err != nil {
			return
		}
	}
	if rerr != nil {
		return
	}
	relayBidirectional(ctx, client, br, up)
}

func (p *Proxy) handlePlainHTTP(ctx context.Context, client net.Conn, br *bufio.Reader, req *http.Request) {
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if host == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	hOnly, port, err := net.SplitHostPort(host)
	if err != nil {
		hOnly = host
		port = "80"
		host = net.JoinHostPort(hOnly, port)
	}
	_ = port

	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	up, err := p.dialUpstream(dialCtx, host)
	cancel()
	if err != nil {
		if strings.Contains(err.Error(), "blocked ") {
			_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer up.Close()
	stopClose := context.AfterFunc(ctx, func() {
		_ = up.Close()
		_ = client.Close()
	})
	defer stopClose()
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Rebuild origin-form HTTP/1.1 request line & headers, stripping RFC 9110 hop-by-hop headers.
	dynamicHop := make(map[string]bool)
	for _, connVal := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				dynamicHop[t] = true
			}
		}
	}
	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "%s %s HTTP/1.1\r\n", req.Method, reqPath)
	fmt.Fprintf(&hdr, "Host: %s\r\n", req.Host)
	for k, vals := range req.Header {
		kl := strings.ToLower(k)
		if kl == "host" || isHopByHopHeader(kl) || dynamicHop[kl] {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	isChunked := len(req.TransferEncoding) > 0 && strings.EqualFold(req.TransferEncoding[0], "chunked")
	if isChunked {
		hdr.WriteString("Transfer-Encoding: chunked\r\n")
	}
	hdr.WriteString("Connection: close\r\n\r\n")
	rawHdr := []byte(hdr.String())

	_ = up.SetWriteDeadline(time.Now().Add(proxyIdleReadTimeout))
	if !p.isExcludedHost(hOnly) && len(rawHdr) > 24 {
		// Split right inside the Host header value to confuse stateless HTTP DPI
		splitPos := strings.Index(hdr.String(), "Host: ")
		if splitPos >= 0 {
			cut := splitPos + 6 + len(req.Host)/2
			if cut > 2 && cut < len(rawHdr)-2 {
				if err := writeSegmented(up, [][]byte{rawHdr[:cut], rawHdr[cut:]}); err != nil {
					return
				}
			} else if _, err := up.Write(rawHdr); err != nil {
				return
			}
		} else if _, err := up.Write(rawHdr); err != nil {
			return
		}
	} else {
		if _, err := up.Write(rawHdr); err != nil {
			return
		}
	}

	if req.Body != nil {
		if isChunked {
			cw := httputil.NewChunkedWriter(&deadlineWriter{conn: up})
			buf := make([]byte, 32*1024)
			for {
				_ = client.SetReadDeadline(time.Now().Add(proxyIdleReadTimeout))
				n, rerr := req.Body.Read(buf)
				if n > 0 {
					if _, werr := cw.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					break
				}
			}
			if err := cw.Close(); err != nil {
				return
			}
			_ = up.SetWriteDeadline(time.Now().Add(proxyIdleReadTimeout))
			if _, err := io.WriteString(up, "\r\n"); err != nil {
				return
			}
		} else {
			copyWithIdleDeadline(up, client, req.Body)
		}
	}
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	copyWithIdleDeadline(client, up, up)
}

type deadlineWriter struct {
	conn net.Conn
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	_ = w.conn.SetWriteDeadline(time.Now().Add(proxyIdleReadTimeout))
	return w.conn.Write(p)
}

func readInitialTLSRecord(client net.Conn, br *bufio.Reader) ([]byte, error) {
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer client.SetReadDeadline(time.Time{})

	buf := make([]byte, 8192)
	n, err := br.Read(buf)
	if n == 0 {
		return nil, err
	}
	// If this looks like a TLS Handshake record (0x16 0x03 0x0x) whose record spans multiple TCP reads
	// (e.g. Chrome X25519MLKEM768 ClientHello ~1.7KB), read until the complete record arrives (up to 8KB).
	if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
		recLen := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
		if recLen > len(buf) {
			recLen = len(buf)
		}
		if n < recLen && err == nil {
			_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			for n < recLen {
				m, rerr := br.Read(buf[n:recLen])
				n += m
				if rerr != nil {
					break
				}
			}
		}
	}
	return buf[:n], nil
}

// FindTLSSNISplitOffset parses a raw TLS ClientHello record and returns the byte offset right in
// the middle of the SNI hostname (extension type 0x0000), or -1 if not a ClientHello with SNI.
func FindTLSSNISplitOffset(data []byte) int {
	// TLS Record header (5) + Handshake header (4) + Version (2) + Random (32) = 43 bytes minimum
	if len(data) < 44 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
		return -1
	}
	pos := 43
	// Session ID
	if pos >= len(data) {
		return -1
	}
	sidLen := int(data[pos])
	pos += 1 + sidLen
	// Cipher Suites
	if pos+2 > len(data) {
		return -1
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	// Compression Methods
	if pos >= len(data) {
		return -1
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	// Extensions Length
	if pos+2 > len(data) {
		return -1
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(data) {
		extEnd = len(data)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// Server Name List: listLen(2) + nameType(1=0x00) + nameLen(2) + nameBytes
			nameLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
			nameStart := pos + 5
			if nameLen > 1 && nameStart+nameLen <= pos+extLen {
				return nameStart + nameLen/2
			}
		}
		pos += extLen
	}
	return -1
}

func isTLSClientHello(data []byte) bool {
	return len(data) >= 44 && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01
}

// SplitTLSRecord fragments a single TLS Handshake ClientHello record (0x16 0x03 <minor> <len> <payload>)
// into TWO valid RFC 5246/8446 TLSPlaintext records split right across the SNI hostname!
// Even stateful DPIs that reassemble TCP segments often fail to parse an SNI broken across a TLS record header.
// Any trailing bytes beyond the first TLS record are appended intact to the second fragment.
func SplitTLSRecord(data []byte) ([][]byte, bool) {
	if !isTLSClientHello(data) {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recLen < 40 || recEnd > len(data) {
		return nil, false
	}
	sniMid := FindTLSSNISplitOffset(data[:recEnd])
	if sniMid <= 6 || sniMid >= recEnd-1 {
		// Fallback split point inside handshake payload if SNI missing
		sniMid = 5 + recLen/2
	}
	part1Len := sniMid - 5
	part2Len := recEnd - sniMid
	if part1Len <= 0 || part2Len <= 0 || part1Len > 0xFFFF || part2Len > 0xFFFF {
		return nil, false
	}

	rec1 := make([]byte, 5+part1Len)
	rec1[0] = data[0] // 0x16 Handshake
	rec1[1] = data[1] // 0x03
	rec1[2] = data[2] // record minor version (typically 0x01)
	binary.BigEndian.PutUint16(rec1[3:5], uint16(part1Len))
	copy(rec1[5:], data[5:sniMid])

	trailing := data[recEnd:]
	rec2 := make([]byte, 5+part2Len+len(trailing))
	rec2[0] = data[0]
	rec2[1] = data[1]
	rec2[2] = data[2]
	binary.BigEndian.PutUint16(rec2[3:5], uint16(part2Len))
	copy(rec2[5:], data[sniMid:recEnd])
	if len(trailing) > 0 {
		copy(rec2[5+part2Len:], trailing)
	}
	return [][]byte{rec1, rec2}, true
}

// SplitTLSClientHello splits a TLS ClientHello into 3 non-overlapping chunks:
// [0:1], [1:sniMid], [sniMid:] (or [0:2], [2:] if no SNI found).
func SplitTLSClientHello(data []byte) [][]byte {
	if len(data) < 6 {
		return [][]byte{data}
	}
	if sniMid := FindTLSSNISplitOffset(data); sniMid > 2 && sniMid < len(data)-1 {
		return [][]byte{data[:1], data[1:sniMid], data[sniMid:]}
	}
	if data[0] == 0x16 && data[1] == 0x03 {
		return [][]byte{data[:2], data[2:]}
	}
	return [][]byte{data}
}

func writeClientHelloWithMode(up net.Conn, data []byte, mode desyncMode) error {
	switch mode {
	case modeTLSRecSplit:
		if recs, ok := SplitTLSRecord(data); ok {
			return writeSegmented(up, recs)
		}
		return writeSplitTLSClientHello(up, data)
	case modeOOBSplit:
		return writeOOBSplit(up, data)
	case modeTLSRecOOB:
		if recs, ok := SplitTLSRecord(data); ok && len(recs) == 2 {
			if _, err := up.Write(recs[0]); err != nil {
				return err
			}
			_ = sendTCPOutOfBandByte(up, 'a')
			time.Sleep(1500 * time.Microsecond)
			_, err := up.Write(recs[1])
			return err
		}
		return writeOOBSplit(up, data)
	default:
		return writeSplitTLSClientHello(up, data)
	}
}

// writeOOBSplit splits the ClientHello across the SNI hostname and injects 1 Winsock MSG_OOB (URG) byte
// right between the halves (pure user-space ByeDPI --oob technique, zero kernel drivers).
func writeOOBSplit(up net.Conn, data []byte) error {
	cut := FindTLSSNISplitOffset(data)
	if cut <= 2 || cut >= len(data)-1 {
		cut = len(data) / 2
	}
	if cut <= 0 || cut >= len(data) {
		_, err := up.Write(data)
		return err
	}
	if _, err := up.Write(data[:cut]); err != nil {
		return err
	}
	// Inject 1 Urgent/OOB byte (falls back gracefully to plain split if OS/mock conn rejects MSG_OOB)
	_ = sendTCPOutOfBandByte(up, 'a')
	time.Sleep(1500 * time.Microsecond)
	_, err := up.Write(data[cut:])
	return err
}

func writeSplitTLSClientHello(up net.Conn, data []byte) error {
	return writeSegmented(up, SplitTLSClientHello(data))
}

func writeSegmented(up net.Conn, chunks [][]byte) error {
	for i, ch := range chunks {
		if len(ch) == 0 {
			continue
		}
		if _, err := up.Write(ch); err != nil {
			return err
		}
		// Tiny inter-segment yield keeps Windows TCP stack from coalescing adjacent writes into 1 segment
		if i < len(chunks)-1 {
			time.Sleep(1500 * time.Microsecond)
		}
	}
	return nil
}

func copyWithIdleDeadline(dst, src net.Conn, reader io.Reader) {
	buf := make([]byte, 32*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(proxyIdleReadTimeout))
		n, rerr := reader.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(proxyIdleReadTimeout))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func relayBidirectional(ctx context.Context, client net.Conn, clientReader io.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		copyWithIdleDeadline(up, client, clientReader)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		copyWithIdleDeadline(client, up, up)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-ctx.Done():
	case <-done:
		timer := time.NewTimer(proxyHalfCloseTimeout)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-done:
		case <-timer.C:
			_ = client.Close()
			_ = up.Close()
		}
	}
}
