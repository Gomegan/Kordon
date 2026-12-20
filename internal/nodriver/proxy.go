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
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultListenAddr is the loopback address for Kordon's user-space zero-driver TCP-split proxy.
// Strictly loopback-only (never 0.0.0.0) so LAN hosts cannot use it.
const DefaultListenAddr = "127.0.0.1:10808"

// Proxy implements a pure user-space HTTP/HTTPS CONNECT proxy that splits TLS ClientHello
// (right inside the SNI hostname) and plain HTTP Host headers using standard TCP sockets
// (TCP_NODELAY) — requiring ZERO kernel drivers (no WinDivert64.sys), completely invisible
// to strict kernel anti-cheats like FACEIT AC and Riot Vanguard.
type Proxy struct {
	mu           sync.Mutex
	ln           net.Listener
	listenAddr   string
	running      bool
	excludeSet   map[string]struct{}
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
	for _, d := range extraExcludeDomains {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if norm != "" {
			excl[norm] = struct{}{}
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.ln = ln
	p.listenAddr = ln.Addr().String()
	p.running = true
	p.excludeSet = excl
	p.cancel = cancel
	p.wg.Add(1)
	p.mu.Unlock()

	go p.acceptLoop(ctx, ln)
	log.Printf("[nodriver] бездрайверный запасной режим запущен на %s (0 драйверов ядра — безопасно для Vanguard/FACEIT)", p.listenAddr)
	return p.listenAddr, nil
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
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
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
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			p.activeConns.Add(1)
			p.handledConns.Add(1)
			defer p.activeConns.Add(-1)
			p.handleClient(ctx, c)
		}(conn)
	}
}

func (p *Proxy) handleClient(ctx context.Context, client net.Conn) {
	defer client.Close()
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

func (p *Proxy) handleConnect(ctx context.Context, client net.Conn, br *bufio.Reader, target string) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = "443"
		target = net.JoinHostPort(host, port)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	up, err := (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", target)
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

	// Read initial TLS ClientHello (including modern Chrome ML-KEM multi-segment ~1.7KB ClientHello)
	// and split it strictly across the SNI hostname without any kernel driver!
	if !p.isExcludedHost(host) {
		first, rerr := readInitialTLSRecord(client, br)
		if len(first) > 0 {
			if err := writeSplitTLSClientHello(up, first); err != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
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

	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	up, err := (&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp", host)
	cancel()
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer up.Close()
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Rebuild origin-form HTTP/1.1 request line & headers
	reqPath := req.URL.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "%s %s HTTP/1.1\r\n", req.Method, reqPath)
	fmt.Fprintf(&hdr, "Host: %s\r\n", req.Host)
	for k, vals := range req.Header {
		kl := strings.ToLower(k)
		if kl == "proxy-connection" || kl == "proxy-authorization" || kl == "host" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	hdr.WriteString("Connection: close\r\n\r\n")
	rawHdr := []byte(hdr.String())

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
		_, _ = io.Copy(up, req.Body)
	}
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.Copy(client, up)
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

func relayBidirectional(ctx context.Context, client net.Conn, clientReader io.Reader, up net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, clientReader)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, up)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	select {
	case <-ctx.Done():
	case <-done:
		select {
		case <-ctx.Done():
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}
