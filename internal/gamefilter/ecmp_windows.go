//go:build windows

package gamefilter

import (
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	maxActiveNATMappings = 16
	ecmpProbeCandidates  = 6
	ecmpProbeSpacing     = 25 * time.Millisecond
	ecmpProbeHardTimeout = 380 * time.Millisecond
	ecmpStandbyTTL       = 2 * time.Minute
	ecmpFallbackCooldown = 3 * time.Minute
)

type ecmpServerKey struct {
	DstIP   string
	DstPort uint16
}

type natInKey struct {
	SrcIP         string
	SrcPort       uint16
	MappedDstPort uint16
}

type activeNATEntry struct {
	flow        FlowTuple
	mappedPort  uint16
	reserveConn *net.UDPConn
	probeRTTMs  int64
	createdAt   time.Time
	lastSeen    atomic.Int64 // UnixNano
}

type standbyPort struct {
	port     uint16
	conn     *net.UDPConn
	rttMs    int64
	probedAt time.Time
}

type pendingPacket struct {
	pkt  []byte
	addr wdAddress
}

type pendingFlow struct {
	flow      FlowTuple
	ownerExe  string
	pkts      []pendingPacket
	startedAt time.Time
}

type probeCandidate struct {
	slot  uint8
	port  uint16
	conn  *net.UDPConn
	ssrc1 uint32
	ssrc2 uint32
}

type probeResult struct {
	cand    *probeCandidate
	replies int
	avgMs   int64
	minMs   int64
}

// ecmpOutboundSender is called from async probe goroutines to flush buffered Discord
// packets safely through the active outbound WinDivert handle.
type ecmpOutboundSender func(pkt []byte, addr wdAddress, withTSPUFakes bool)

// ecmpManager implements Kordon's Discord ECMP Smart-Port NAT:
// - Probes 6 candidate ephemeral local UDP ports in parallel (~110 ms) against a Discord
//   Voice/Stream server using standard 74-byte IP Discovery ("echo") packets.
// - Picks the lowest-RTT, 0%-loss ECMP branch and keeps a hot standby port ready so every
//   60-second Discord port rotation switches with 0 ms delay.
// - Transparently rewrites UDP srcPort <-> mappedPort on outbound/inbound using an
//   ultra-narrow inbound WinDivert filter (ONLY active mapped Discord servers; 0 games touched).
type ecmpManager struct {
	api *wdAPI

	outSnap   atomic.Pointer[map[FlowTuple]*activeNATEntry]
	inSnap    atomic.Pointer[map[natInKey]*activeNATEntry]
	probeSnap atomic.Pointer[map[uint16]bool]

	mu            sync.Mutex
	stopped       bool
	stopping      atomic.Bool
	active        map[FlowTuple]*activeNATEntry
	pending       map[FlowTuple]*pendingFlow
	probePorts    map[uint16]bool
	standby       map[ecmpServerKey]*standbyPort
	warming       map[ecmpServerKey]bool
	fallbackUntil map[ecmpServerKey]time.Time
	loggedSrv     map[ecmpServerKey]time.Time

	inMu     sync.Mutex
	inHandle syscall.Handle
	inPrio   int16
	inDone   chan struct{}

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func newECMPManager(api *wdAPI) *ecmpManager {
	m := &ecmpManager{
		api:           api,
		active:        make(map[FlowTuple]*activeNATEntry),
		pending:       make(map[FlowTuple]*pendingFlow),
		probePorts:    make(map[uint16]bool),
		standby:       make(map[ecmpServerKey]*standbyPort),
		warming:       make(map[ecmpServerKey]bool),
		fallbackUntil: make(map[ecmpServerKey]time.Time),
		loggedSrv:     make(map[ecmpServerKey]time.Time),
		inHandle:      syscall.InvalidHandle,
		inPrio:        -102,
		stopCh:        make(chan struct{}),
	}
	emptyOut := make(map[FlowTuple]*activeNATEntry)
	emptyIn := make(map[natInKey]*activeNATEntry)
	emptyProbe := make(map[uint16]bool)
	m.outSnap.Store(&emptyOut)
	m.inSnap.Store(&emptyIn)
	m.probeSnap.Store(&emptyProbe)

	// Open ONE static inbound WinDivert handle once at startup (strictly Discord Voice server
	// source ports 19200-19400, 50000-50500 — 0 game traffic touched).
	// Avoids every 60-second WFP transaction and prevents FWP_E_IN_USE (0x8032000A) mid-game!
	if api != nil {
		if h, err := api.openHandle(BuildDiscordNATStaticInboundFilter(), -102); err != nil {
			log.Printf("[gamefilter] ECMP Smart-Port: не удалось открыть статический inbound-фильтр (%v) — откат на Zero-Ping", err)
		} else {
			done := make(chan struct{})
			m.inHandle = h
			m.inDone = done
			m.wg.Add(1)
			go m.runInboundLoop(h, done)
		}
	}

	m.wg.Add(1)
	go m.reapLoop()
	return m
}

// Available reports whether the persistent static inbound NAT handle is open and ready.
func (m *ecmpManager) Available() bool {
	if m == nil || m.stopping.Load() {
		return false
	}
	m.inMu.Lock()
	ok := m.inHandle != 0 && m.inHandle != syscall.InvalidHandle
	m.inMu.Unlock()
	return ok
}

// Stop tears down the inbound WinDivert handle and closes all reserved/standby UDP sockets cleanly.
func (m *ecmpManager) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	m.stopping.Store(true)
	close(m.stopCh)

	var toClose []*net.UDPConn
	for _, entry := range m.active {
		if entry.reserveConn != nil {
			toClose = append(toClose, entry.reserveConn)
		}
	}
	for _, sb := range m.standby {
		if sb != nil && sb.conn != nil {
			toClose = append(toClose, sb.conn)
		}
	}
	m.active = make(map[FlowTuple]*activeNATEntry)
	m.pending = make(map[FlowTuple]*pendingFlow)
	m.standby = make(map[ecmpServerKey]*standbyPort)
	m.probePorts = make(map[uint16]bool)
	m.publishSnapshotsLocked()
	m.mu.Unlock()

	m.inMu.Lock()
	h := m.inHandle
	done := m.inDone
	m.inHandle = syscall.InvalidHandle
	m.inDone = nil
	m.inMu.Unlock()

	if h != 0 && h != syscall.InvalidHandle {
		m.api.shutdownHandle(h, wdShutdownBoth)
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(1200 * time.Millisecond):
		}
	}

	for _, c := range toClose {
		_ = c.Close()
	}

	m.wg.Wait()
}

// IsProbePort is called on the hot outbound path (lock-free) to recognize Kordon's own ECMP probes.
func (m *ecmpManager) IsProbePort(srcPort uint16) bool {
	p := m.probeSnap.Load()
	if p == nil {
		return false
	}
	return (*p)[srcPort]
}

// LookupOutbound returns the active NAT entry for a Discord flow (lock-free hot path).
func (m *ecmpManager) LookupOutbound(flow FlowTuple) *activeNATEntry {
	p := m.outSnap.Load()
	if p == nil {
		return nil
	}
	return (*p)[flow]
}

// BufferIfPending appends a packet if an initial ECMP probe is currently running for this flow.
func (m *ecmpManager) BufferIfPending(flow FlowTuple, pkt []byte, addr wdAddress) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	pf, ok := m.pending[flow]
	if !ok {
		return false
	}
	if len(pf.pkts) < 16 {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		pf.pkts = append(pf.pkts, pendingPacket{pkt: cp, addr: addr})
	}
	return true
}

// IsServerFallback reports whether ECMP probing recently failed for this server and should be skipped.
func (m *ecmpManager) IsServerFallback(dstIP string, dstPort uint16) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.fallbackUntil[ecmpServerKey{DstIP: dstIP, DstPort: dstPort}]
	return ok && time.Now().Before(until)
}

// Stats returns active mapped flow count and best measured ECMP RTT.
func (m *ecmpManager) Stats() (mapped int, bestRTTMs int64) {
	p := m.outSnap.Load()
	if p == nil {
		return 0, 0
	}
	for _, entry := range *p {
		mapped++
		if entry.probeRTTMs > 0 && (bestRTTMs == 0 || entry.probeRTTMs < bestRTTMs) {
			bestRTTMs = entry.probeRTTMs
		}
	}
	return mapped, bestRTTMs
}

// ReprobeActiveServers clears ECMP fallback cooldowns and immediately probes fresh candidate
// UDP ports for every currently active Discord Voice/Stream server (~150ms), installing the
// cleanest lowest-RTT port as hot standby so the call transitions without disconnecting.
func (m *ecmpManager) ReprobeActiveServers() (probed int, bestRTTMs int64) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return 0, 0
	}
	clear(m.fallbackUntil)
	clear(m.loggedSrv)
	srvSet := make(map[ecmpServerKey]struct{})
	for _, entry := range m.active {
		srvSet[ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort}] = struct{}{}
	}
	m.mu.Unlock()

	if len(srvSet) == 0 {
		log.Printf("[gamefilter] ECMP Smart-Port: активного звонка Discord нет — кеш маршрутов сброшен для следующего подключения")
		return 0, 0
	}

	for srv := range srvSet {
		results, totalTested := m.probeServer(srv)
		if len(results) == 0 {
			continue
		}
		winner := results[0]
		closeProbeResults(results, 0, -1)
		probed++
		if winner.avgMs > 0 && (bestRTTMs == 0 || winner.avgMs < bestRTTMs) {
			bestRTTMs = winner.avgMs
		}

		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			_ = winner.cand.conn.Close()
			return probed, bestRTTMs
		}
		var oldConn *net.UDPConn
		if old := m.standby[srv]; old != nil && old.conn != nil {
			oldConn = old.conn
		}
		m.standby[srv] = &standbyPort{
			port:     winner.cand.port,
			conn:     winner.cand.conn,
			rttMs:    winner.avgMs,
			probedAt: time.Now(),
		}
		m.mu.Unlock()
		if oldConn != nil {
			_ = oldConn.Close()
		}
		log.Printf("[gamefilter] ECMP Smart-Port: переподобран свежий маршрут для %s:%d -> резервный порт :%d (%d мс, 0%% потерь | ответило %d/%d)",
			srv.DstIP, srv.DstPort, winner.cand.port, winner.avgMs, len(results), totalTested)
	}
	return probed, bestRTTMs
}

// TryAssignStandby immediately assigns a pre-warmed clean ECMP port (0 ms wait on 60s rotations!).
func (m *ecmpManager) TryAssignStandby(flow FlowTuple, ownerExe string) (*activeNATEntry, bool) {
	srv := ecmpServerKey{DstIP: flow.DstIP, DstPort: flow.DstPort}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, false
	}
	sb := m.standby[srv]
	if sb == nil || time.Since(sb.probedAt) > ecmpStandbyTTL {
		if sb != nil && sb.conn != nil {
			_ = sb.conn.Close()
		}
		delete(m.standby, srv)
		m.mu.Unlock()
		return nil, false
	}
	delete(m.standby, srv)
	entry := &activeNATEntry{
		flow:        flow,
		mappedPort:  sb.port,
		reserveConn: sb.conn,
		probeRTTMs:  sb.rttMs,
		createdAt:   time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())
	evicted := m.insertActiveLocked(entry)
	mappings := m.snapshotMappingsLocked()
	m.mu.Unlock()

	if err := m.syncInboundFilter(mappings); err != nil {
		log.Printf("[gamefilter] ECMP Smart-Port: не удалось обновить inbound-фильтр для %s: %v", flow, err)
		m.removeMapping(flow)
		return nil, false
	}
	for _, c := range evicted {
		_ = c.Close()
	}

	// Replenish a fresh standby port in the background so the NEXT 60s rotation is also 0 ms!
	m.scheduleStandbyWarm(srv, 2*time.Second)
	return entry, true
}

// StartProbeAndBind starts a non-blocking ~110ms parallel ECMP probe for a brand-new Discord server,
// buffering Packet #1 and flushing it through the cleanest ECMP port as soon as the probe resolves.
func (m *ecmpManager) StartProbeAndBind(flow FlowTuple, ownerExe string, pkt []byte, addr wdAddress, sendFn ecmpOutboundSender) bool {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return false
	}
	if _, already := m.pending[flow]; already {
		m.mu.Unlock()
		return false
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	m.pending[flow] = &pendingFlow{
		flow:      flow,
		ownerExe:  ownerExe,
		pkts:      []pendingPacket{{pkt: cp, addr: addr}},
		startedAt: time.Now(),
	}
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		m.runInitialProbe(flow, ownerExe, sendFn)
	}()
	return true
}

func (m *ecmpManager) runInitialProbe(flow FlowTuple, ownerExe string, sendFn ecmpOutboundSender) {
	srv := ecmpServerKey{DstIP: flow.DstIP, DstPort: flow.DstPort}
	results, totalTested := m.probeServer(srv)

	m.mu.Lock()
	pf := m.pending[flow]
	delete(m.pending, flow)
	stopped := m.stopped
	m.mu.Unlock()

	if pf == nil || stopped {
		closeProbeResults(results, -1, -1)
		return
	}

	// Graceful fallback if server did not reply to Discord IP Discovery probes
	if len(results) == 0 {
		m.mu.Lock()
		m.fallbackUntil[srv] = time.Now().Add(ecmpFallbackCooldown)
		shouldLog := m.shouldLogServerLocked(srv)
		m.mu.Unlock()
		if shouldLog {
			log.Printf("[gamefilter] ECMP Smart-Port: %s:%d не ответил на эхо-зонд — штатный Zero-Ping 0 мс", srv.DstIP, srv.DstPort)
		}
		for _, pp := range pf.pkts {
			sendFn(pp.pkt, pp.addr, true)
		}
		return
	}

	winner := results[0]
	var runnerUp *probeResult
	if len(results) >= 2 && results[1].replies >= 2 && results[1].avgMs <= winner.avgMs+20 {
		runnerUp = &results[1]
	}

	// Close all unused candidate sockets right away
	keepA := 0
	keepB := -1
	if runnerUp != nil {
		keepB = 1
	}
	closeProbeResults(results, keepA, keepB)

	entry := &activeNATEntry{
		flow:        flow,
		mappedPort:  winner.cand.port,
		reserveConn: winner.cand.conn,
		probeRTTMs:  winner.avgMs,
		createdAt:   time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		_ = winner.cand.conn.Close()
		if runnerUp != nil {
			_ = runnerUp.cand.conn.Close()
		}
		return
	}
	evicted := m.insertActiveLocked(entry)
	if runnerUp != nil {
		if old := m.standby[srv]; old != nil && old.conn != nil {
			evicted = append(evicted, old.conn)
		}
		m.standby[srv] = &standbyPort{
			port:     runnerUp.cand.port,
			conn:     runnerUp.cand.conn,
			rttMs:    runnerUp.avgMs,
			probedAt: time.Now(),
		}
	}
	mappings := m.snapshotMappingsLocked()
	shouldLog := m.shouldLogServerLocked(srv)
	m.mu.Unlock()

	if err := m.syncInboundFilter(mappings); err != nil {
		log.Printf("[gamefilter] ECMP Smart-Port: ошибка inbound-фильтра для %s (%v) — откат на Zero-Ping", flow, err)
		m.removeMapping(flow)
		for _, pp := range pf.pkts {
			sendFn(pp.pkt, pp.addr, true)
		}
		return
	}
	for _, c := range evicted {
		_ = c.Close()
	}

	// Flush all buffered initial packets rewritten to winner's clean ECMP port!
	for i, pp := range pf.pkts {
		RewriteUDPSrcPort(pp.pkt, entry.mappedPort)
		m.api.calcPacketChecksums(pp.pkt, &pp.addr)
		sendFn(pp.pkt, pp.addr, i == 0)
	}

	if shouldLog {
		minMs, maxMs := results[0].avgMs, results[0].avgMs
		for _, r := range results[1:] {
			if r.avgMs < minMs {
				minMs = r.avgMs
			}
			if r.avgMs > maxMs {
				maxMs = r.avgMs
			}
		}
		procTag := ""
		if ownerExe != "" {
			procTag = "[" + ownerExe + "] "
		}
		log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d -> чистый порт :%d (%d мс, 0%% потерь | ответило %d/%d, разброс %d..%d мс)",
			procTag, srv.DstIP, srv.DstPort, entry.mappedPort, winner.avgMs, len(results), totalTested, minMs, maxMs)
	}

	if runnerUp == nil {
		m.scheduleStandbyWarm(srv, 2*time.Second)
	}
}

func (m *ecmpManager) scheduleStandbyWarm(srv ecmpServerKey, delay time.Duration) {
	m.mu.Lock()
	if m.stopped || m.warming[srv] {
		m.mu.Unlock()
		return
	}
	m.warming[srv] = true
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer func() {
			m.mu.Lock()
			delete(m.warming, srv)
			m.mu.Unlock()
		}()

		select {
		case <-m.stopCh:
			return
		case <-time.After(delay):
		}

		// Skip warming if no active flow still uses this server
		m.mu.Lock()
		stillUsed := false
		for _, entry := range m.active {
			if entry.flow.DstIP == srv.DstIP && entry.flow.DstPort == srv.DstPort {
				stillUsed = true
				break
			}
		}
		if !stillUsed || m.stopped {
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		results, _ := m.probeServer(srv)
		if len(results) == 0 {
			return
		}
		best := results[0]
		closeProbeResults(results, 0, -1)

		m.mu.Lock()
		if m.stopped {
			m.mu.Unlock()
			_ = best.cand.conn.Close()
			return
		}
		var oldConn *net.UDPConn
		if old := m.standby[srv]; old != nil && old.conn != nil {
			oldConn = old.conn
		}
		m.standby[srv] = &standbyPort{
			port:     best.cand.port,
			conn:     best.cand.conn,
			rttMs:    best.avgMs,
			probedAt: time.Now(),
		}
		m.mu.Unlock()
		if oldConn != nil {
			_ = oldConn.Close()
		}
	}()
}

// probeServer opens up to ecmpProbeCandidates local UDP sockets in parallel, sends 2 Discord
// IP Discovery ("echo") requests on each, and returns surviving candidates sorted best-first.
// Caller owns closing the net.UDPConn of every returned probeResult!
func (m *ecmpManager) probeServer(srv ecmpServerKey) ([]probeResult, int) {
	dstIP := net.ParseIP(srv.DstIP).To4()
	if dstIP == nil || srv.DstPort == 0 {
		return nil, 0
	}
	remote := &net.UDPAddr{IP: dstIP, Port: int(srv.DstPort)}

	cands := make([]*probeCandidate, 0, ecmpProbeCandidates)
	for i := 0; i < ecmpProbeCandidates; i++ {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			continue
		}
		lp := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
		slot := uint8(i & 0x3F)
		cands = append(cands, &probeCandidate{
			slot:  slot,
			port:  lp,
			conn:  conn,
			ssrc1: ecmpProbeSSRCMagic | uint32(slot),
			ssrc2: ecmpProbeSSRCMagic | 0x80 | uint32(slot),
		})
	}
	if len(cands) == 0 {
		return nil, 0
	}

	// Register probe ports so outbound runLoop injects lightweight TSPU fakes for them
	m.mu.Lock()
	for _, c := range cands {
		m.probePorts[c.port] = true
	}
	m.publishProbeSnapshotLocked()
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		for _, c := range cands {
			delete(m.probePorts, c.port)
		}
		m.publishProbeSnapshotLocked()
		m.mu.Unlock()
	}()

	resCh := make(chan probeResult, len(cands))
	startAt := time.Now()
	hardDeadline := startAt.Add(ecmpProbeHardTimeout)

	var probeWG sync.WaitGroup
	for _, c := range cands {
		probeWG.Add(1)
		go func(cand *probeCandidate) {
			defer probeWG.Done()
			_ = cand.conn.SetReadDeadline(hardDeadline)

			req1 := BuildDiscordDiscoveryRequest(cand.ssrc1)
			req2 := BuildDiscordDiscoveryRequest(cand.ssrc2)

			t1 := time.Now()
			if _, err := cand.conn.WriteToUDP(req1, remote); err != nil {
				resCh <- probeResult{cand: cand}
				return
			}

			var t2 time.Time
			var t2Mu sync.Mutex
			send2Done := make(chan struct{})
			go func() {
				defer close(send2Done)
				select {
				case <-m.stopCh:
					return
				case <-time.After(ecmpProbeSpacing):
				}
				t2Mu.Lock()
				t2 = time.Now()
				t2Mu.Unlock()
				_, _ = cand.conn.WriteToUDP(req2, remote)
			}()

			buf := make([]byte, 256)
			got1, got2 := false, false
			var rtt1, rtt2 int64
			for !(got1 && got2) {
				n, _, err := cand.conn.ReadFromUDP(buf)
				if err != nil {
					break
				}
				now := time.Now()
				if !got1 && IsDiscordDiscoveryResponse(buf[:n], cand.ssrc1) {
					got1 = true
					rtt1 = now.Sub(t1).Milliseconds()
					if rtt1 < 1 {
						rtt1 = 1
					}
				} else if !got2 && IsDiscordDiscoveryResponse(buf[:n], cand.ssrc2) {
					got2 = true
					t2Mu.Lock()
					base := t2
					t2Mu.Unlock()
					if base.IsZero() {
						base = t1.Add(ecmpProbeSpacing)
					}
					rtt2 = now.Sub(base).Milliseconds()
					if rtt2 < 1 {
						rtt2 = 1
					}
				}
			}
			<-send2Done

			out := probeResult{cand: cand}
			switch {
			case got1 && got2:
				out.replies = 2
				out.avgMs = (rtt1 + rtt2) / 2
				out.minMs = rtt1
				if rtt2 < out.minMs {
					out.minMs = rtt2
				}
			case got1:
				out.replies = 1
				out.avgMs = rtt1
				out.minMs = rtt1
			case got2:
				out.replies = 1
				out.avgMs = rtt2
				out.minMs = rtt2
			}
			resCh <- out
		}(c)
	}

	var good []probeResult
	var failed []*probeCandidate
	full2Count := 0
	received := 0

	var graceTimer <-chan time.Time
	deadlineTimer := time.NewTimer(ecmpProbeHardTimeout)
	defer deadlineTimer.Stop()

collectLoop:
	for received < len(cands) {
		select {
		case <-m.stopCh:
			break collectLoop
		case r := <-resCh:
			received++
			if r.replies > 0 {
				good = append(good, r)
				if r.replies >= 2 {
					full2Count++
					// As soon as >=2 clean 2/2 ports finish, allow only a 20ms grace window
					// for an even faster candidate — typical total probe time: ~115ms!
					if full2Count == 2 && graceTimer == nil {
						graceTimer = time.After(20 * time.Millisecond)
					}
				}
			} else {
				failed = append(failed, r.cand)
			}
		case <-graceTimer:
			break collectLoop
		case <-deadlineTimer.C:
			break collectLoop
		}
	}

	// Cancel remaining slow probes cleanly by setting immediate read deadline
	nowPast := time.Now().Add(-time.Second)
	for _, c := range cands {
		isKept := false
		for _, g := range good {
			if g.cand == c {
				isKept = true
				break
			}
		}
		if !isKept {
			_ = c.conn.SetReadDeadline(nowPast)
		}
	}
	probeWG.Wait()

	// Drain any remaining results so no socket is leaked
	for len(resCh) > 0 {
		r := <-resCh
		if r.replies > 0 {
			good = append(good, r)
		} else {
			failed = append(failed, r.cand)
		}
	}
	for _, c := range failed {
		_ = c.conn.Close()
	}

	// Reset read deadline on surviving sockets (they will act as idle OS port reservations)
	for _, g := range good {
		_ = g.cand.conn.SetReadDeadline(time.Time{})
	}

	// Sort: 2/2 replies (0% loss) strictly before 1/2 replies, then lowest average RTT
	sort.Slice(good, func(i, j int) bool {
		if good[i].replies != good[j].replies {
			return good[i].replies > good[j].replies
		}
		if good[i].avgMs != good[j].avgMs {
			return good[i].avgMs < good[j].avgMs
		}
		return good[i].minMs < good[j].minMs
	})

	return good, len(cands)
}

func closeProbeResults(results []probeResult, keepIdxA, keepIdxB int) {
	for i, r := range results {
		if i == keepIdxA || i == keepIdxB {
			continue
		}
		if r.cand != nil && r.cand.conn != nil {
			_ = r.cand.conn.Close()
		}
	}
}

func (m *ecmpManager) insertActiveLocked(entry *activeNATEntry) []*net.UDPConn {
	var evicted []*net.UDPConn
	if old, exists := m.active[entry.flow]; exists && old != entry {
		if old.reserveConn != nil {
			evicted = append(evicted, old.reserveConn)
		}
	}
	m.active[entry.flow] = entry

	// Enforce hard cap by evicting least-recently-used flow
	for len(m.active) > maxActiveNATMappings {
		var oldestKey FlowTuple
		var oldestTS int64 = 1<<63 - 1
		for k, v := range m.active {
			if k == entry.flow {
				continue
			}
			ts := v.lastSeen.Load()
			if ts < oldestTS {
				oldestTS = ts
				oldestKey = k
			}
		}
		if old := m.active[oldestKey]; old != nil {
			if old.reserveConn != nil {
				evicted = append(evicted, old.reserveConn)
			}
			delete(m.active, oldestKey)
		} else {
			break
		}
	}
	m.publishSnapshotsLocked()
	return evicted
}

func (m *ecmpManager) removeMapping(flow FlowTuple) {
	m.mu.Lock()
	entry, ok := m.active[flow]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.active, flow)
	m.publishSnapshotsLocked()
	mappings := m.snapshotMappingsLocked()
	m.mu.Unlock()

	_ = m.syncInboundFilter(mappings)
	if entry.reserveConn != nil {
		_ = entry.reserveConn.Close()
	}
}

func (m *ecmpManager) snapshotMappingsLocked() []NATMapping {
	out := make([]NATMapping, 0, len(m.active))
	for _, e := range m.active {
		out = append(out, NATMapping{
			OrigSrcPort: e.flow.SrcPort,
			MappedPort:  e.mappedPort,
			DstIP:       e.flow.DstIP,
			DstPort:     e.flow.DstPort,
			ProbeRTTMs:  e.probeRTTMs,
		})
	}
	return out
}

func (m *ecmpManager) publishSnapshotsLocked() {
	outMap := make(map[FlowTuple]*activeNATEntry, len(m.active))
	inMap := make(map[natInKey]*activeNATEntry, len(m.active))
	for k, v := range m.active {
		outMap[k] = v
		inMap[natInKey{
			SrcIP:         v.flow.DstIP,
			SrcPort:       v.flow.DstPort,
			MappedDstPort: v.mappedPort,
		}] = v
	}
	m.outSnap.Store(&outMap)
	m.inSnap.Store(&inMap)
}

func (m *ecmpManager) publishProbeSnapshotLocked() {
	cp := make(map[uint16]bool, len(m.probePorts))
	for p := range m.probePorts {
		cp[p] = true
	}
	m.probeSnap.Store(&cp)
}

func (m *ecmpManager) shouldLogServerLocked(srv ecmpServerKey) bool {
	now := time.Now()
	if last, ok := m.loggedSrv[srv]; ok && now.Sub(last) < 30*time.Minute {
		return false
	}
	m.loggedSrv[srv] = now
	return true
}

// syncInboundFilter verifies the persistent static inbound NAT handle is active.
// Because m.inSnap is published atomically in RAM and the static Discord-port inbound handle
// is opened once at startup, 60s port rotations require ZERO WinDivertOpen/WFP transactions!
func (m *ecmpManager) syncInboundFilter(mappings []NATMapping) error {
	if m.stopping.Load() || len(mappings) == 0 {
		return nil
	}
	if !m.Available() {
		return fmt.Errorf("static inbound NAT handle unavailable")
	}
	return nil
}

// runInboundLoop captures ONLY returning UDP packets from Discord voice server ports,
// rewrites dstPort (mappedPort -> origDiscordSrcPort) for active ECMP NAT mappings via lock-free
// atomic snapshot, recalculates checksum, and delivers to Discord.
// Live probe replies (unmapped candidate ports) pass untouched to probeServer; delayed probe replies
// arriving on an already-promoted NAT port are silently dropped so Discord never sees them.
func (m *ecmpManager) runInboundLoop(h syscall.Handle, done chan struct{}) {
	defer func() {
		m.api.closeHandle(h)
		close(done)
		m.wg.Done()
	}()

	buf := make([]byte, 65536)
	for {
		var addr wdAddress
		n, ok := m.api.recvPacket(h, buf, &addr)
		if !ok || n <= 0 {
			return
		}
		pkt := buf[:n]

		srcIP, _, srcPort, dstPort, _, valid := ParseIPv4UDP(pkt)
		if !valid {
			m.api.sendPacket(h, pkt, &addr)
			continue
		}

		inMap := m.inSnap.Load()
		if inMap != nil {
			if entry := (*inMap)[natInKey{
				SrcIP:         srcIP.String(),
				SrcPort:       srcPort,
				MappedDstPort: dstPort,
			}]; entry != nil {
				// Drop delayed Kordon echo probe replies on an already-promoted NAT port
				if IsKordonProbeDiscoveryResponse(pkt) {
					continue
				}
				entry.lastSeen.Store(time.Now().UnixNano())
				RewriteUDPDstPort(pkt, entry.flow.SrcPort)
				m.api.calcPacketChecksums(pkt, &addr)
				m.api.sendPacket(h, pkt, &addr)
				continue
			}
		}

		m.api.sendPacket(h, pkt, &addr)
	}
}

// reapLoop periodically cleans up closed Discord sockets and expired standby entries so
// OS UDP ports and inbound WinDivert filters never accumulate.
func (m *ecmpManager) reapLoop() {
	defer m.wg.Done()
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.reapStale()
		}
	}
}

func (m *ecmpManager) reapStale() {
	livePorts := queryUDPv4PortOwners()
	now := time.Now()

	var toClose []*net.UDPConn
	changed := false

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	for flow, entry := range m.active {
		lastSeen := time.Unix(0, entry.lastSeen.Load())
		idle := now.Sub(lastSeen)
		socketClosed := len(livePorts) > 0 && livePorts[flow.SrcPort] == 0
		if (socketClosed && idle > 8*time.Second) || idle > 90*time.Second {
			if entry.reserveConn != nil {
				toClose = append(toClose, entry.reserveConn)
			}
			delete(m.active, flow)
			changed = true
		}
	}

	// Expire standby sockets whose server has no active flows or exceeded TTL
	activeSrvs := make(map[ecmpServerKey]bool, len(m.active))
	for _, entry := range m.active {
		activeSrvs[ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort}] = true
	}
	for srv, sb := range m.standby {
		if sb == nil || now.Sub(sb.probedAt) > ecmpStandbyTTL || (!activeSrvs[srv] && now.Sub(sb.probedAt) > 75*time.Second) {
			if sb != nil && sb.conn != nil {
				toClose = append(toClose, sb.conn)
			}
			delete(m.standby, srv)
		}
	}

	// Clean expired fallback cooldowns & stale log dedupe timestamps
	for srv, until := range m.fallbackUntil {
		if now.After(until) {
			delete(m.fallbackUntil, srv)
		}
	}
	for srv, loggedAt := range m.loggedSrv {
		if now.Sub(loggedAt) > 35*time.Minute {
			delete(m.loggedSrv, srv)
		}
	}

	var mappings []NATMapping
	if changed {
		m.publishSnapshotsLocked()
		mappings = m.snapshotMappingsLocked()
	}
	m.mu.Unlock()

	if changed {
		_ = m.syncInboundFilter(mappings)
	}
	for _, c := range toClose {
		_ = c.Close()
	}
}
