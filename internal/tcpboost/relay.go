package tcpboost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

const (
	DefaultBindIP         = "127.10.44.3"
	DefaultListenAddr     = "127.10.44.3:443"
	DefaultRaceCandidates = 12

	maxConcurrentConns        = 64
	maxUniqueRaceIPs          = 6
	maxLastWinnerSlots        = 3
	clientHelloReadTimeout    = 5 * time.Second
	maxClientHelloRecordLen   = 16384
	dialRaceTimeout           = 4500 * time.Millisecond
	clientHelloWriteTimeout   = 2 * time.Second
	primaryServerHelloTimeout = 2500 * time.Millisecond
	backupServerHelloTimeout  = 3000 * time.Millisecond
	backupWaitTimeout         = 1500 * time.Millisecond
	idleRelayTimeout          = 2 * time.Minute
	halfCloseRelayTimeout     = 30 * time.Second
	ipCacheTTL                = 3 * time.Minute
	copyBufSize               = 64 * 1024
)

// DefaultHosts lists high-throughput single-connection upload hosts routed through TCP Smart-Port.
var DefaultHosts = []string{
	"discord-attachments-uploads-prd.storage.googleapis.com",
}

// Status exposes live metrics and diagnostics for Kordon's Web UI and diagnostic reports.
type Status struct {
	Running         bool     `json:"running"`
	ListenAddr      string   `json:"listen_addr,omitempty"`
	Hosts           []string `json:"hosts,omitempty"`
	ActiveConns     int64    `json:"active_conns"`
	TotalConns      int64    `json:"total_conns"`
	Failovers       int64    `json:"failovers"`
	LastWinnerIP    string   `json:"last_winner_ip,omitempty"`
	LastWinnerRTTMs int64    `json:"last_winner_rtt_ms,omitempty"`
	BytesUp         int64    `json:"bytes_up"`
	BytesDown       int64    `json:"bytes_down"`
	LastError       string   `json:"last_error,omitempty"`
}

type cachedIPs struct {
	ips       []string
	expiresAt time.Time
}

type dialResult struct {
	ip    string
	conn  net.Conn
	rttMs int64
}

// Relay is a local zero-MITM TLS-passthrough TCP Smart-Port accelerator.
// On every incoming TLS connection to an allowlisted host, it extracts only the plaintext SNI,
// races multiple TCP connections across distinct local ephemeral ports and public upstream IPs,
// verifies the winner returns a TLS ServerHello (failing over once to the runner-up if needed),
// and streams raw encrypted bytes in both directions without terminating or inspecting TLS.
type Relay struct {
	resolver       *dns.Resolver
	boundIfIdx     atomic.Uint32
	ifGen          atomic.Uint64
	sem            chan struct{}
	raceCandidates int

	lifecycleMu sync.Mutex
	mu          sync.Mutex
	running  bool
	listen   string
	hosts    []string
	allowSet map[string]struct{}
	ln       net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	ipMu         sync.RWMutex
	ipCache      map[string]cachedIPs
	lastWinnerIP map[string]string

	activeConns atomic.Int64
	totalConns  atomic.Int64
	failovers   atomic.Int64
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64
	lastWinRTT  atomic.Int64
	statMu      sync.RWMutex
	lastWinIP   string
	lastErr     string

	resolveHook  func(ctx context.Context, host string) ([]string, error)
	dialHook     func(ctx context.Context, ip, port string) (net.Conn, error)
	upstreamPort string
}

// New creates an idle TCP Smart-Port relay backed by Kordon's DoH-only resolver.
func New(resolver *dns.Resolver) *Relay {
	return &Relay{
		resolver:       resolver,
		sem:            make(chan struct{}, maxConcurrentConns),
		raceCandidates: DefaultRaceCandidates,
		ipCache:        make(map[string]cachedIPs),
		lastWinnerIP:   make(map[string]string),
		upstreamPort:   "443",
	}
}

// SetBoundIfIndex pins outbound IPv4 TCP race dials to the physical NIC interface index (0 disables pinning)
// and clears the upstream IP cache whenever the active NIC changes.
func (r *Relay) SetBoundIfIndex(ifIdx uint32) {
	if r == nil {
		return
	}
	if prev := r.boundIfIdx.Swap(ifIdx); prev != ifIdx {
		r.ifGen.Add(1)
		r.ipMu.Lock()
		clear(r.ipCache)
		clear(r.lastWinnerIP)
		r.ipMu.Unlock()
	}
}

// Start binds listenAddr (e.g. "127.10.44.3:443") and begins accepting TLS-passthrough connections
// strictly for the normalized allowlist of hosts. Returns the actual bound address.
func (r *Relay) Start(listenAddr string, hosts []string) (string, error) {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	r.stopLocked()

	normHosts := make([]string, 0, len(hosts))
	allow := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		nh := normalizeHost(h)
		if nh == "" {
			continue
		}
		if _, dup := allow[nh]; dup {
			continue
		}
		allow[nh] = struct{}{}
		normHosts = append(normHosts, nh)
	}
	if len(normHosts) == 0 {
		return "", errors.New("empty TCPBoost allowlist")
	}

	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		r.setLastError(err.Error())
		return "", err
	}

	ctx, cancel := context.WithCancel(context.Background())
	boundAddr := ln.Addr().String()

	r.mu.Lock()
	r.running = true
	r.listen = boundAddr
	r.hosts = normHosts
	r.allowSet = allow
	r.ln = ln
	r.cancel = cancel
	r.statMu.Lock()
	r.lastErr = ""
	r.statMu.Unlock()
	r.wg.Add(1)
	r.mu.Unlock()

	go r.acceptLoop(ctx, ln)
	return boundAddr, nil
}

// Stop closes the listener, cancels active races/connections, and waits cleanly for workers.
func (r *Relay) Stop() {
	if r == nil {
		return
	}
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	r.stopLocked()
}

func (r *Relay) stopLocked() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	ln := r.ln
	cancel := r.cancel
	r.ln = nil
	r.cancel = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	r.wg.Wait()
}

// Status returns a thread-safe snapshot of relay state and transfer metrics.
func (r *Relay) Status() Status {
	if r == nil {
		return Status{}
	}
	r.mu.Lock()
	running := r.running
	listen := r.listen
	hosts := append([]string(nil), r.hosts...)
	r.mu.Unlock()

	r.statMu.RLock()
	winIP := r.lastWinIP
	lastErr := r.lastErr
	r.statMu.RUnlock()

	return Status{
		Running:         running,
		ListenAddr:      listen,
		Hosts:           hosts,
		ActiveConns:     r.activeConns.Load(),
		TotalConns:      r.totalConns.Load(),
		Failovers:       r.failovers.Load(),
		LastWinnerIP:    winIP,
		LastWinnerRTTMs: r.lastWinRTT.Load(),
		BytesUp:         r.bytesUp.Load(),
		BytesDown:       r.bytesDown.Load(),
		LastError:       lastErr,
	}
}

func (r *Relay) setLastError(msg string) {
	r.statMu.Lock()
	r.lastErr = msg
	r.statMu.Unlock()
}

func (r *Relay) acceptLoop(ctx context.Context, ln net.Listener) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case r.sem <- struct{}{}:
			r.wg.Add(1)
			go func(c net.Conn) {
				defer func() {
					<-r.sem
					r.wg.Done()
				}()
				r.handleConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (r *Relay) isAllowedHost(host string) bool {
	nh := normalizeHost(host)
	if nh == "" {
		return false
	}
	r.mu.Lock()
	_, ok := r.allowSet[nh]
	r.mu.Unlock()
	return ok
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

func isValidSNIHostname(s string) bool {
	if s == "" || len(s) > 253 || s[0] == '.' || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	prevDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ExtractTLSSNI parses a raw TLS ClientHello record and returns the lowercased SNI hostname.
func ExtractTLSSNI(data []byte) (string, bool) {
	if len(data) < 44 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	recEnd := 5 + recLen
	if recLen < 40 || recEnd > len(data) {
		recEnd = len(data)
	}
	if recEnd < 44 {
		return "", false
	}
	hsLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	hsEnd := 9 + hsLen
	if hsEnd > recEnd {
		hsEnd = recEnd
	}
	pos := 43 // record(5) + handshake(4) + legacy_version(2) + random(32)
	if pos >= hsEnd {
		return "", false
	}
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > hsEnd {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos >= hsEnd {
		return "", false
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > hsEnd {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > hsEnd {
		extEnd = hsEnd
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			lPos := pos + 2
			lEnd := lPos + listLen
			if lEnd > pos+extLen {
				lEnd = pos + extLen
			}
			for lPos+3 <= lEnd {
				nameType := data[lPos]
				nameLen := int(binary.BigEndian.Uint16(data[lPos+1 : lPos+3]))
				lPos += 3
				if lPos+nameLen > lEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					sni := normalizeHost(string(data[lPos : lPos+nameLen]))
					if isValidSNIHostname(sni) {
						return sni, true
					}
				}
				lPos += nameLen
			}
		}
		pos += extLen
	}
	return "", false
}

func readClientHello(conn net.Conn) ([]byte, string, error) {
	if err := conn.SetReadDeadline(time.Now().Add(clientHelloReadTimeout)); err != nil {
		return nil, "", err
	}
	defer conn.SetReadDeadline(time.Time{})

	var hdr [5]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, "", err
	}
	if hdr[0] != 0x16 || hdr[1] != 0x03 {
		return nil, "", errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 40 || recLen > maxClientHelloRecordLen {
		return nil, "", fmt.Errorf("invalid TLS ClientHello length %d", recLen)
	}
	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(conn, raw[5:]); err != nil {
		return nil, "", err
	}
	sni, ok := ExtractTLSSNI(raw)
	if !ok {
		return nil, "", errors.New("missing SNI in TLS ClientHello")
	}
	return raw, sni, nil
}

// filterPublicIPv4 retains strictly deduplicated public unicast IPv4 strings, rejecting
// loopback, private, unspecified, link-local, multicast, CGNAT, and benchmarking ranges.
func filterPublicIPv4(raw []string) []string {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsPrivate() || v4.IsUnspecified() ||
			v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsMulticast() {
			continue
		}
		if v4[0] == 0 ||
			(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) ||
			v4[0] >= 240 {
			continue
		}
		norm := v4.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func (r *Relay) resolveUpstreamIPs(ctx context.Context, host string) ([]string, error) {
	now := time.Now()
	r.ipMu.RLock()
	ent, ok := r.ipCache[host]
	r.ipMu.RUnlock()
	if ok && now.Before(ent.expiresAt) && len(ent.ips) > 0 {
		return append([]string(nil), ent.ips...), nil
	}

	gen := r.ifGen.Load()
	var raw []string
	var err error
	if r.resolveHook != nil {
		raw, err = r.resolveHook(ctx, host)
	} else if r.resolver != nil {
		rCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		ips, rerr := r.resolver.ResolveDoHOnlyIPv4(rCtx, host)
		cancel()
		err = rerr
		if rerr == nil {
			raw = make([]string, 0, len(ips))
			for _, ip := range ips {
				raw = append(raw, ip.String())
			}
		}
	} else {
		return nil, errors.New("resolver not configured")
	}
	if err != nil {
		return nil, err
	}
	pub := filterPublicIPv4(raw)
	if len(pub) == 0 {
		return nil, fmt.Errorf("no public IPv4 upstreams resolved for %s", host)
	}

	if r.ifGen.Load() == gen {
		r.ipMu.Lock()
		if r.ifGen.Load() == gen {
			r.ipCache[host] = cachedIPs{
				ips:       pub,
				expiresAt: time.Now().Add(ipCacheTTL),
			}
		}
		r.ipMu.Unlock()
	}
	return append([]string(nil), pub...), nil
}

// buildRaceTargets builds up to count dial targets favoring lastWinIP (at most maxLastWinnerSlots
// when multiple IPs exist) while spreading remaining dials round-robin across up to maxUniqueRaceIPs.
func buildRaceTargets(ips []string, lastWinIP string, count int) []string {
	if len(ips) == 0 || count <= 0 {
		return nil
	}
	pool := ips
	if len(pool) > maxUniqueRaceIPs {
		pool = pool[:maxUniqueRaceIPs]
	}
	hasWinner := false
	others := make([]string, 0, len(pool))
	for _, ip := range pool {
		if lastWinIP != "" && ip == lastWinIP {
			hasWinner = true
		} else {
			others = append(others, ip)
		}
	}
	// If lastWinIP sits beyond the first maxUniqueRaceIPs entries, still include it up front.
	if !hasWinner && lastWinIP != "" {
		for _, ip := range ips[len(pool):] {
			if ip == lastWinIP {
				hasWinner = true
				break
			}
		}
	}

	out := make([]string, 0, count)
	if hasWinner {
		slots := count
		if len(others) > 0 && slots > maxLastWinnerSlots {
			slots = maxLastWinnerSlots
		}
		for i := 0; i < slots; i++ {
			out = append(out, lastWinIP)
		}
	}
	if len(others) == 0 {
		for len(out) < count {
			out = append(out, pool[0])
		}
		return out
	}
	idx := 0
	for len(out) < count {
		out = append(out, others[idx%len(others)])
		idx++
	}
	return out
}

func (r *Relay) dialUpstream(ctx context.Context, ip, port string) (net.Conn, error) {
	if r.dialHook != nil {
		return r.dialHook(ctx, ip, port)
	}
	d := &net.Dialer{
		Timeout:   dialRaceTimeout,
		KeepAlive: 30 * time.Second,
		Control:   netif.ControlBindPublicDial(r.boundIfIdx.Load()),
	}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

func tryServerHello(dr dialResult, clientHello []byte, readTimeout time.Duration) ([]byte, error) {
	if err := dr.conn.SetWriteDeadline(time.Now().Add(clientHelloWriteTimeout)); err != nil {
		return nil, err
	}
	if _, err := dr.conn.Write(clientHello); err != nil {
		return nil, err
	}
	if err := dr.conn.SetWriteDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if err := dr.conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return nil, err
	}
	buf := make([]byte, 8192)
	n, err := dr.conn.Read(buf)
	if n == 0 {
		if err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	if err != nil {
		return nil, err
	}
	if n < 2 || buf[0] != 0x16 || buf[1] != 0x03 {
		return nil, errors.New("upstream did not return TLS handshake record")
	}
	if err := dr.conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (r *Relay) handleConn(ctx context.Context, client net.Conn) {
	r.activeConns.Add(1)
	defer r.activeConns.Add(-1)
	defer client.Close()

	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClient()

	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	clientHello, sni, err := readClientHello(client)
	if err != nil {
		return
	}
	if !r.isAllowedHost(sni) {
		return
	}

	ips, err := r.resolveUpstreamIPs(ctx, sni)
	if err != nil {
		r.setLastError(err.Error())
		log.Printf("[tcpboost] не удалось определить IP для %s: %v", sni, err)
		return
	}

	r.ipMu.RLock()
	lastWin := r.lastWinnerIP[sni]
	r.ipMu.RUnlock()

	candCount := r.raceCandidates
	if candCount <= 0 {
		candCount = DefaultRaceCandidates
	}
	targets := buildRaceTargets(ips, lastWin, candCount)
	port := r.upstreamPort
	if port == "" {
		port = "443"
	}

	raceCtx, cancelRace := context.WithTimeout(ctx, dialRaceTimeout)
	wonCh := make(chan dialResult, 2)
	allDone := make(chan struct{})
	var raceWG sync.WaitGroup

	for _, targetIP := range targets {
		raceWG.Add(1)
		go func(ip string) {
			defer raceWG.Done()
			t0 := time.Now()
			conn, derr := r.dialUpstream(raceCtx, ip, port)
			if derr != nil {
				return
			}
			rttMs := max(int64(1), time.Since(t0).Milliseconds())
			select {
			case wonCh <- dialResult{ip: ip, conn: conn, rttMs: rttMs}:
			case <-raceCtx.Done():
				_ = conn.Close()
			}
		}(targetIP)
	}
	go func() {
		raceWG.Wait()
		close(allDone)
	}()

	// Always cancel losing dials and drain/close any unread sockets returned via wonCh.
	defer func() {
		cancelRace()
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			<-allDone
			for {
				select {
				case extra := <-wonCh:
					if extra.conn != nil {
						_ = extra.conn.Close()
					}
				default:
					return
				}
			}
		}()
	}()

	var primary dialResult
	select {
	case primary = <-wonCh:
	case <-allDone:
		r.setLastError(fmt.Sprintf("all %d dials failed for %s", len(targets), sni))
		return
	case <-raceCtx.Done():
		r.setLastError(fmt.Sprintf("dial race timeout for %s", sni))
		return
	}

	winner := primary
	serverHello, helloErr := tryServerHello(primary, clientHello, primaryServerHelloTimeout)
	usedFailover := false
	if helloErr != nil {
		_ = primary.conn.Close()
		var backup dialResult
		gotBackup := false
		bTimer := time.NewTimer(backupWaitTimeout)
		select {
		case backup = <-wonCh:
			gotBackup = true
		case <-allDone:
		case <-bTimer.C:
		case <-ctx.Done():
		}
		bTimer.Stop()
		if !gotBackup {
			r.setLastError(fmt.Sprintf("primary handshake failed for %s: %v", sni, helloErr))
			return
		}
		r.failovers.Add(1)
		usedFailover = true
		winner = backup
		serverHello, helloErr = tryServerHello(backup, clientHello, backupServerHelloTimeout)
		if helloErr != nil {
			_ = backup.conn.Close()
			r.setLastError(fmt.Sprintf("backup handshake failed for %s: %v", sni, helloErr))
			return
		}
	}

	// Winning socket completed ServerHello — abort all losing race dials immediately!
	cancelRace()
	defer winner.conn.Close()
	stopUp := context.AfterFunc(ctx, func() { _ = winner.conn.Close() })
	defer stopUp()

	_ = winner.conn.SetDeadline(time.Time{})
	_ = client.SetDeadline(time.Time{})

	r.totalConns.Add(1)
	r.lastWinRTT.Store(winner.rttMs)
	r.statMu.Lock()
	r.lastWinIP = winner.ip
	r.statMu.Unlock()
	r.ipMu.Lock()
	r.lastWinnerIP[sni] = winner.ip
	r.ipMu.Unlock()

	if usedFailover {
		log.Printf("[tcpboost] Discord Upload %s -> %s (резервная ветка, %d мс TCP, гонка %d портов)", sni, winner.ip, winner.rttMs, len(targets))
	} else {
		log.Printf("[tcpboost] Discord Upload %s -> %s (%d мс TCP, гонка %d портов)", sni, winner.ip, winner.rttMs, len(targets))
	}

	if nw, werr := client.Write(serverHello); nw > 0 {
		r.bytesDown.Add(int64(nw))
		if werr != nil {
			return
		}
	} else if werr != nil {
		return
	}

	copyDir := func(dst, src net.Conn, counter *atomic.Int64) {
		buf := make([]byte, copyBufSize)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleRelayTimeout))
			nr, rerr := src.Read(buf)
			if nr > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idleRelayTimeout))
				nw, werr := dst.Write(buf[:nr])
				if nw > 0 {
					counter.Add(int64(nw))
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		copyDir(winner.conn, client, &r.bytesUp)
		done <- struct{}{}
	}()
	go func() {
		copyDir(client, winner.conn, &r.bytesDown)
		done <- struct{}{}
	}()
	completed := 0
	select {
	case <-ctx.Done():
	case <-done:
		completed++
		timer := time.NewTimer(halfCloseRelayTimeout)
		select {
		case <-ctx.Done():
		case <-done:
			completed++
		case <-timer.C:
			_ = client.Close()
			_ = winner.conn.Close()
		}
		timer.Stop()
	}
	if completed < 2 {
		_ = client.Close()
		_ = winner.conn.Close()
		for completed < 2 {
			<-done
			completed++
		}
	}
}
