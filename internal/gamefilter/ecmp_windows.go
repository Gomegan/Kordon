//go:build windows

package gamefilter

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"kordon/internal/netif"
)

const (
	maxActiveNATMappings             = 24
	ecmpProbeCandidates              = 8
	ecmpDiscordProbeCandidates       = 20
	ecmpRakNetProbeCandidates        = 16
	ecmpRobloxRaceCandidates         = 16
	ecmpDiscordProbeCount            = 5
	ecmpDiscordEarlyGraceThresholdMs = 60
	ecmpRakNetPingCount              = 5
	ecmpRakNetPingSpacing            = 30 * time.Millisecond
	ecmpRakNetPingDetectTimeout      = 220 * time.Millisecond
	ecmpRakNetPingHardTimeout        = 550 * time.Millisecond
	ecmpRakNetEarlyGraceThresholdMs  = 60
	ecmpProbeSpacing                 = 25 * time.Millisecond
	ecmpGameProbeCount               = 4
	ecmpGameProbeSpacing             = 45 * time.Millisecond
	ecmpProbeHardTimeout             = 550 * time.Millisecond
	ecmpGameProbeHardTimeout         = 500 * time.Millisecond
	ecmpFirstReplyTimeout            = 650 * time.Millisecond
	ecmpFirstReplyDrainWindow        = 550 * time.Millisecond
	maxConcurrentGameProbes          = 3
	maxConcurrentDiscordProbes       = 4
	maxDiscordWaitersPerServer       = 4
	ecmpStandbyTTL                   = 90 * time.Second
	ecmpStandbyRefreshAge            = 45 * time.Second
	ecmpStandbyWarmMaxAttempts       = 3
	ecmpStandbyWarmRetryDelay        = 5 * time.Second
	ecmpStandbyMaxRTTDeltaMs         = 35
	ecmpFallbackCooldown             = 3 * time.Minute
	discordInboundSilenceThreshold   = 5 * time.Second
	discordRepunchCooldown           = 3 * time.Second
	discordRepunchMaxAttempts        = 3
	probeKindNone             uint8 = 0
	probeKindDiscord          uint8 = 1
	probeKindGame             uint8 = 2
)

const wsaEMsgSize = syscall.Errno(10040) // Windows WSAEMSGSIZE

func isUDPMsgSizeErr(err error) bool {
	return errors.Is(err, wsaEMsgSize)
}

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
	flow         FlowTuple
	mappedPort   uint16
	reserveConn  *net.UDPConn
	probeRTTMs   int64
	isGame       bool
	isQoS        bool
	dscpDisabled atomic.Bool
	createdAt    time.Time
	lastSeen     atomic.Int64  // UnixNano
	lastOutSeen  atomic.Int64  // UnixNano of last outbound packet
	lastInSeen   atomic.Int64  // UnixNano of last inbound packet (0 until first server reply)
	lastRepunch  atomic.Int64  // UnixNano of last mid-call TSPU recovery re-punch
	repunchCount atomic.Uint32 // consecutive recovery attempts since last inbound packet
}

// noteOutbound records an outbound packet timestamp and decides (lock-free) whether an active
// Discord Voice/Stream NAT mapping needs a mid-call TSPU recovery fake burst due to >=5s of
// inbound UDP silence while outbound packets continue flowing.
func (e *activeNATEntry) noteOutbound(nowNS int64) (attempt uint32, silentSec int64, shouldRepunch bool) {
	e.lastSeen.Store(nowNS)
	e.lastOutSeen.Store(nowNS)
	if e.isGame {
		return 0, 0, false
	}
	inNS := e.lastInSeen.Load()
	if inNS <= 0 {
		return 0, 0, false
	}
	// Fix AUD-056: keep an independent emergency attempt slot once silence reaches >= 16s
	// so Discord standby rotation is never blocked if earlier repunches hit discordRepunchMaxAttempts.
	silentNS := nowNS - inNS
	if silentNS < int64(discordInboundSilenceThreshold) {
		return 0, 0, false
	}
	isEmergency := silentNS >= int64(16*time.Second)
	maxAllowed := uint32(discordRepunchMaxAttempts)
	if isEmergency {
		maxAllowed = uint32(discordRepunchMaxAttempts + 1)
	}
	curCount := e.repunchCount.Load()
	if curCount >= maxAllowed {
		return 0, 0, false
	}
	prevRP := e.lastRepunch.Load()
	if curCount < uint32(discordRepunchMaxAttempts) {
		if prevRP > 0 && nowNS-prevRP < int64(discordRepunchCooldown) {
			return 0, 0, false
		}
	} else if prevRP > 0 && nowNS-prevRP < int64(time.Second) {
		return 0, 0, false
	}
	if !e.lastRepunch.CompareAndSwap(prevRP, nowNS) {
		return 0, 0, false
	}
	attempt = e.repunchCount.Add(1)
	if attempt > maxAllowed {
		return 0, 0, false
	}
	return attempt, silentNS / int64(time.Second), true
}

// noteInbound records an inbound packet timestamp and clears any active recovery counter,
// returning (true, previousAttempts) when a stalled Discord mapping resumes receiving UDP.
func (e *activeNATEntry) noteInbound(nowNS int64) (recovered bool, attempts uint32) {
	e.lastSeen.Store(nowNS)
	e.lastInSeen.Store(nowNS)
	if prev := e.repunchCount.Swap(0); prev > 0 {
		e.lastRepunch.Store(0)
		return true, prev
	}
	return false, 0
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
	sendFn    ecmpOutboundSender
	startedAt time.Time
}

type probeCandidate struct {
	slot  uint8
	port  uint16
	conn  *net.UDPConn
	ssrcs [ecmpDiscordProbeCount]uint32
}

// discordProbeSSRC packs up to 32 candidate slots (5 low bits) and up to 8 probe indices
// (3 middle bits) inside Kordon's ecmpProbeSSRCMagic (0x4B4F5200..0x4B4F52FF) namespace.
func discordProbeSSRC(slot uint8, probeIdx int) uint32 {
	return ecmpProbeSSRCMagic | (uint32(probeIdx&0x07) << 5) | uint32(slot&0x1F)
}

type probeResult struct {
	cand     *probeCandidate
	sent     int
	replies  int
	avgMs    int64
	minMs    int64
	maxMs    int64
	jitterMs int64
	scoreMs  int64
}

// ecmpOutboundSender is called from async probe goroutines to flush buffered Discord or game
// packets safely through the active outbound WinDivert handle.
type ecmpOutboundSender func(pkt []byte, addr wdAddress, isGame bool, fakeRepeats int)

// ecmpManager implements Kordon's Discord & Tier-1 Game ECMP Smart-Port NAT:
//   - Probes 6 candidate local UDP ports in parallel against Discord Voice (IP Discovery) or
//     stateless Tier-1 game handshakes (RakNet, Unreal, STUN, DTLS-HVR).
//   - Picks the lowest-RTT, 0%-loss ECMP branch and transparently rewrites UDP srcPort <-> mappedPort
//     via ONE persistent static inbound WinDivert handle (0 runtime WFP churn).
type ecmpManager struct {
	api  *wdAPI
	opts Options

	outSnap   atomic.Pointer[map[FlowTuple]*activeNATEntry]
	inSnap    atomic.Pointer[map[natInKey]*activeNATEntry]
	probeSnap atomic.Pointer[map[uint16]uint8]
	raceSnap  atomic.Pointer[map[natInKey]*firstReplyRace]

	mu               sync.Mutex
	stopped          bool
	stopping         atomic.Bool
	active           map[FlowTuple]*activeNATEntry
	pending          map[FlowTuple]*pendingFlow
	probePorts       map[uint16]uint8
	racePorts        map[natInKey]*firstReplyRace
	standby            map[ecmpServerKey]*standbyPort
	warming            map[ecmpServerKey]bool
	lastStandbyAttempt map[ecmpServerKey]time.Time
	fallbackUntil      map[ecmpServerKey]time.Time
	loggedSrv        map[ecmpServerKey]time.Time
	qosEntries       map[string]*activeNATEntry
	qosWarming       map[string]bool
	qosLastUse       map[string]time.Time
	gamePortCursor      uint32
	activeGameProbes    int
	activeDiscordProbes int
	probingDiscord      map[ecmpServerKey]bool
	pendingWaiters      map[ecmpServerKey][]FlowTuple
	probeServerHook     func(srv ecmpServerKey) ([]probeResult, int)
	standbyRetryDelay   time.Duration

	inMu     sync.Mutex
	inHandle syscall.Handle
	inPrio   int16
	inDone   chan struct{}

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func newECMPManager(api *wdAPI, opts Options) *ecmpManager {
	if !opts.IncludeDiscordVoice && !opts.IncludeGames && !opts.DiscordECMPPinning && !opts.GameECMPPinning {
		opts.IncludeDiscordVoice = true
		opts.DiscordECMPPinning = true
	}
	m := &ecmpManager{
		api:           api,
		opts:          opts,
		active:        make(map[FlowTuple]*activeNATEntry),
		pending:       make(map[FlowTuple]*pendingFlow),
		probePorts:    make(map[uint16]uint8),
		racePorts:     make(map[natInKey]*firstReplyRace),
		standby:            make(map[ecmpServerKey]*standbyPort),
		warming:            make(map[ecmpServerKey]bool),
		lastStandbyAttempt: make(map[ecmpServerKey]time.Time),
		fallbackUntil:      make(map[ecmpServerKey]time.Time),
		loggedSrv:          make(map[ecmpServerKey]time.Time),
		probingDiscord:     make(map[ecmpServerKey]bool),
		pendingWaiters:     make(map[ecmpServerKey][]FlowTuple),
		qosEntries:         make(map[string]*activeNATEntry),
		qosWarming:    make(map[string]bool),
		qosLastUse:    make(map[string]time.Time),
		inHandle:      syscall.InvalidHandle,
		inPrio:        -102,
		stopCh:        make(chan struct{}),
	}
	emptyOut := make(map[FlowTuple]*activeNATEntry)
	emptyIn := make(map[natInKey]*activeNATEntry)
	emptyProbe := make(map[uint16]uint8)
	emptyRace := make(map[natInKey]*firstReplyRace)
	m.outSnap.Store(&emptyOut)
	m.inSnap.Store(&emptyIn)
	m.probeSnap.Store(&emptyProbe)
	m.raceSnap.Store(&emptyRace)

	// Open ONE static inbound WinDivert handle once at startup covering enabled Discord Voice
	// source bands and/or reserved Game ECMP local ports (43000..43127).
	// Avoids every runtime WFP transaction and prevents FWP_E_IN_USE (0x8032000A) mid-game!
	if api != nil {
		if inFilter := BuildStaticECMPInboundFilter(opts); inFilter != "" {
			if h, err := openWinDivertWithRetry(
				func() (syscall.Handle, error) { return api.openHandle(inFilter, -102) },
				nil,
				time.Sleep,
			); err != nil {
				log.Printf("[gamefilter] ECMP Smart-Port: не удалось открыть статический inbound-фильтр (%v) — откат на Zero-Ping", err)
			} else {
				done := make(chan struct{})
				m.inHandle = h
				m.inDone = done
				m.wg.Add(1)
				go m.runInboundLoop(h, done)
			}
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
	for _, entry := range m.qosEntries {
		if entry != nil && entry.reserveConn != nil {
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
	m.pendingWaiters = make(map[ecmpServerKey][]FlowTuple)
	m.standby = make(map[ecmpServerKey]*standbyPort)
	m.lastStandbyAttempt = make(map[ecmpServerKey]time.Time)
	m.probePorts = make(map[uint16]uint8)
	m.racePorts = make(map[natInKey]*firstReplyRace)
	m.qosEntries = make(map[string]*activeNATEntry)
	m.qosWarming = make(map[string]bool)
	m.qosLastUse = make(map[string]time.Time)
	m.publishSnapshotsLocked()
	m.publishRaceSnapshotLocked()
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

// ProbePortKind is called on the hot outbound path (lock-free) to identify Kordon's own
// Discord or Game ECMP probe packets.
func (m *ecmpManager) ProbePortKind(srcPort uint16) uint8 {
	p := m.probeSnap.Load()
	if p == nil {
		return probeKindNone
	}
	return (*p)[srcPort]
}

// IsProbePort reports whether srcPort belongs to any active Kordon ECMP probe socket.
func (m *ecmpManager) IsProbePort(srcPort uint16) bool {
	return m.ProbePortKind(srcPort) != probeKindNone
}

// LookupOutbound returns the active NAT entry for a Discord flow (lock-free hot path).
func (m *ecmpManager) LookupOutbound(flow FlowTuple) *activeNATEntry {
	p := m.outSnap.Load()
	if p == nil {
		return nil
	}
	return (*p)[flow]
}

// HasActiveGameServer reports whether an active non-QoS game ECMP NAT mapping exists for dstIP (lock-free).
func (m *ecmpManager) HasActiveGameServer(dstIP string) bool {
	p := m.outSnap.Load()
	if p == nil {
		return false
	}
	for _, entry := range *p {
		if entry.isGame && !entry.isQoS && entry.flow.DstIP == dstIP {
			return true
		}
	}
	return false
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
	return m.isServerFallbackLocked(dstIP, dstPort)
}

func (m *ecmpManager) isServerFallbackLocked(dstIP string, dstPort uint16) bool {
	until, ok := m.fallbackUntil[ecmpServerKey{DstIP: dstIP, DstPort: dstPort}]
	return ok && time.Now().Before(until)
}

// Stats returns active Discord and Game mapped flow counts and best measured ECMP RTTs.
func (m *ecmpManager) Stats() (discordMapped int, discordBestRTTMs int64, gameMapped int, gameBestRTTMs int64) {
	p := m.outSnap.Load()
	if p == nil {
		return 0, 0, 0, 0
	}
	for _, entry := range *p {
		if entry.isGame {
			gameMapped++
			if entry.probeRTTMs > 0 && (gameBestRTTMs == 0 || entry.probeRTTMs < gameBestRTTMs) {
				gameBestRTTMs = entry.probeRTTMs
			}
			continue
		}
		discordMapped++
		if entry.probeRTTMs > 0 && (discordBestRTTMs == 0 || entry.probeRTTMs < discordBestRTTMs) {
			discordBestRTTMs = entry.probeRTTMs
		}
	}
	return discordMapped, discordBestRTTMs, gameMapped, gameBestRTTMs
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
	m.wg.Add(1)
	defer m.wg.Done()
	clear(m.fallbackUntil)
	clear(m.loggedSrv)
	clear(m.lastStandbyAttempt)
	srvSet := make(map[ecmpServerKey]struct{})
	for _, entry := range m.active {
		if entry.isGame {
			continue
		}
		srvSet[ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort}] = struct{}{}
	}
	m.mu.Unlock()

	if len(srvSet) == 0 {
		log.Printf("[gamefilter] ECMP Smart-Port: активного звонка Discord нет — кеш маршрутов сброшен для следующего подключения")
		return 0, 0
	}

	for srv := range srvSet {
		results, totalTested := m.runDiscordProbe(srv)
		if len(results) == 0 {
			continue
		}
		winner := results[0]
		if winner.replies < ecmpDiscordProbeCount {
			closeProbeResults(results, -1, -1)
			log.Printf("[gamefilter] ECMP Smart-Port: для %s:%d не найдена ветка без потерь (%d/%d ответов из %d портов) — прежний резерв сохранён",
				srv.DstIP, srv.DstPort, winner.replies, ecmpDiscordProbeCount, totalTested)
			continue
		}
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
		var oldConn *net.UDPConn
		if sb != nil && sb.conn != nil {
			oldConn = sb.conn
		}
		delete(m.standby, srv)
		m.mu.Unlock()
		if oldConn != nil {
			_ = oldConn.Close()
		}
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
// Sibling sockets targeting the same server during an active probe queue as waiters (zero duplicate probes)
// and receive runner-up clean ports atomically when the single probe finishes.
func (m *ecmpManager) StartProbeAndBind(flow FlowTuple, ownerExe string, pkt []byte, addr wdAddress, sendFn ecmpOutboundSender) bool {
	srv := ecmpServerKey{DstIP: flow.DstIP, DstPort: flow.DstPort}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return false
	}
	if _, already := m.pending[flow]; already {
		m.mu.Unlock()
		return false
	}
	if m.probingDiscord[srv] {
		if len(m.pendingWaiters[srv]) >= maxDiscordWaitersPerServer {
			m.mu.Unlock()
			return false
		}
		if m.pendingWaiters == nil {
			m.pendingWaiters = make(map[ecmpServerKey][]FlowTuple)
		}
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		m.pending[flow] = &pendingFlow{
			flow:      flow,
			ownerExe:  ownerExe,
			pkts:      []pendingPacket{{pkt: cp, addr: addr}},
			sendFn:    sendFn,
			startedAt: time.Now(),
		}
		m.pendingWaiters[srv] = append(m.pendingWaiters[srv], flow)
		m.mu.Unlock()
		return true
	}
	if m.activeDiscordProbes >= maxConcurrentDiscordProbes {
		m.mu.Unlock()
		return false
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	m.activeDiscordProbes++
	m.probingDiscord[srv] = true
	m.pending[flow] = &pendingFlow{
		flow:      flow,
		ownerExe:  ownerExe,
		pkts:      []pendingPacket{{pkt: cp, addr: addr}},
		sendFn:    sendFn,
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

func (m *ecmpManager) runDiscordProbe(srv ecmpServerKey) ([]probeResult, int) {
	if m.probeServerHook != nil {
		return m.probeServerHook(srv)
	}
	return m.probeServer(srv)
}

// InvalidateAndWarmStandby drops any cached standby port for srv, resets its refresh throttle,
// and immediately triggers an emergency bounded background search for a fresh branch (immune to
// base-RTT drift so mid-call blackout failover never starves).
func (m *ecmpManager) InvalidateAndWarmStandby(srv ecmpServerKey) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	var oldConn *net.UDPConn
	if old := m.standby[srv]; old != nil {
		oldConn = old.conn
		delete(m.standby, srv)
	}
	delete(m.lastStandbyAttempt, srv)
	m.mu.Unlock()

	if oldConn != nil {
		_ = oldConn.Close()
	}
	m.scheduleStandbyWarmOpts(srv, 0, true)
}

// RotateFlowToStandby atomically replaces a stalled active Discord Voice/Stream NAT mapping
// with a fresh standby port (allocating a new immutable *activeNATEntry so lock-free readers
// remain race-free), disables DSCP on the rotated entry, closes the old reservation socket
// outside m.mu, and immediately schedules an emergency standby replenishment.
func (m *ecmpManager) RotateFlowToStandby(flow FlowTuple) (*activeNATEntry, uint16, bool) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, 0, false
	}
	old := m.active[flow]
	if old == nil || old.isGame {
		m.mu.Unlock()
		return nil, 0, false
	}
	srv := ecmpServerKey{DstIP: old.flow.DstIP, DstPort: old.flow.DstPort}
	sb := m.standby[srv]
	if sb == nil || sb.conn == nil || sb.port == 0 || sb.port == old.mappedPort || time.Since(sb.probedAt) > ecmpStandbyTTL {
		m.mu.Unlock()
		return nil, 0, false
	}
	delete(m.standby, srv)

	nowNS := time.Now().UnixNano()
	newEntry := &activeNATEntry{
		flow:        old.flow,
		mappedPort:  sb.port,
		reserveConn: sb.conn,
		probeRTTMs:  sb.rttMs,
		createdAt:   old.createdAt,
	}
	newEntry.dscpDisabled.Store(true)
	newEntry.lastSeen.Store(nowNS)
	newEntry.lastOutSeen.Store(nowNS)
	newEntry.lastInSeen.Store(old.lastInSeen.Load())
	newEntry.lastRepunch.Store(old.lastRepunch.Load())
	newEntry.repunchCount.Store(old.repunchCount.Load())

	oldPort := old.mappedPort
	oldConn := old.reserveConn
	m.active[flow] = newEntry
	m.publishSnapshotsLocked()
	m.mu.Unlock()

	if oldConn != nil {
		_ = oldConn.Close()
	}
	m.scheduleStandbyWarmOpts(srv, time.Second, true)
	return newEntry, oldPort, true
}

func (m *ecmpManager) runInitialProbe(flow FlowTuple, ownerExe string, sendFn ecmpOutboundSender) {
	srv := ecmpServerKey{DstIP: flow.DstIP, DstPort: flow.DstPort}
	released := false
	releaseProbe := func() {
		if released {
			return
		}
		released = true
		delete(m.probingDiscord, srv)
		if m.activeDiscordProbes > 0 {
			m.activeDiscordProbes--
		}
	}
	defer func() {
		if !released {
			m.mu.Lock()
			releaseProbe()
			m.mu.Unlock()
		}
	}()
	results, totalTested := m.runDiscordProbe(srv)

	type assignedWaiter struct {
		pf    *pendingFlow
		entry *activeNATEntry
	}

	flushFallback := func(pf *pendingFlow) {
		if pf == nil {
			return
		}
		fn := pf.sendFn
		if fn == nil {
			fn = sendFn
		}
		if fn == nil {
			return
		}
		for _, pp := range pf.pkts {
			fn(pp.pkt, pp.addr, false, 3)
		}
	}

	// Keep flow (and waiters) in m.pending until promotion into m.active commits atomically under m.mu
	// and release probingDiscord in the EXACT same lock section so sibling Discord sockets never strand!
	m.mu.Lock()
	pf := m.pending[flow]
	delete(m.pending, flow)
	waiterFlows := m.pendingWaiters[srv]
	delete(m.pendingWaiters, srv)
	releaseProbe()
	var waiterPFs []*pendingFlow
	for _, wf := range waiterFlows {
		if wpf := m.pending[wf]; wpf != nil {
			delete(m.pending, wf)
			waiterPFs = append(waiterPFs, wpf)
		}
	}
	stopped := m.stopped
	if pf == nil || stopped {
		m.mu.Unlock()
		closeProbeResults(results, -1, -1)
		return
	}

	// Graceful fallback if server did not reply to Discord IP Discovery probes
	if len(results) == 0 {
		m.fallbackUntil[srv] = time.Now().Add(ecmpFallbackCooldown)
		shouldLog := m.shouldLogServerLocked(srv)
		m.mu.Unlock()
		if shouldLog {
			log.Printf("[gamefilter] ECMP Smart-Port: %s:%d не ответил на эхо-зонд — штатный Zero-Ping 0 мс", srv.DstIP, srv.DstPort)
		}
		flushFallback(pf)
		for _, wpf := range waiterPFs {
			flushFallback(wpf)
		}
		return
	}

	now := time.Now()
	winner := results[0]
	kept := make(map[int]bool, len(waiterPFs)+2)
	kept[0] = true

	entry := &activeNATEntry{
		flow:        flow,
		mappedPort:  winner.cand.port,
		reserveConn: winner.cand.conn,
		probeRTTMs:  winner.avgMs,
		createdAt:   now,
	}
	entry.lastSeen.Store(now.UnixNano())
	evicted := m.insertActiveLocked(entry)

	nextIdx := 1
	var assignedWaiters []assignedWaiter
	var fallbackWaiters []*pendingFlow
	for _, wpf := range waiterPFs {
		if nextIdx < len(results) && results[nextIdx].replies >= ecmpDiscordProbeCount && results[nextIdx].scoreMs <= winner.scoreMs+35 {
			wr := results[nextIdx]
			kept[nextIdx] = true
			nextIdx++
			wEntry := &activeNATEntry{
				flow:        wpf.flow,
				mappedPort:  wr.cand.port,
				reserveConn: wr.cand.conn,
				probeRTTMs:  wr.avgMs,
				createdAt:   now,
			}
			wEntry.lastSeen.Store(now.UnixNano())
			evicted = append(evicted, m.insertActiveLocked(wEntry)...)
			assignedWaiters = append(assignedWaiters, assignedWaiter{pf: wpf, entry: wEntry})
		} else {
			fallbackWaiters = append(fallbackWaiters, wpf)
		}
	}

	standbyAssigned := false
	if nextIdx < len(results) && results[nextIdx].replies >= ecmpDiscordProbeCount && results[nextIdx].scoreMs <= winner.scoreMs+25 {
		sr := results[nextIdx]
		kept[nextIdx] = true
		if old := m.standby[srv]; old != nil && old.conn != nil {
			evicted = append(evicted, old.conn)
		}
		m.standby[srv] = &standbyPort{
			port:     sr.cand.port,
			conn:     sr.cand.conn,
			rttMs:    sr.avgMs,
			probedAt: now,
		}
		standbyAssigned = true
	}

	mappings := m.snapshotMappingsLocked()
	shouldLog := m.shouldLogServerLocked(srv)
	m.mu.Unlock()

	closeProbeResultsSet(results, kept)
	for _, c := range evicted {
		_ = c.Close()
	}

	if err := m.syncInboundFilter(mappings); err != nil {
		log.Printf("[gamefilter] ECMP Smart-Port: ошибка inbound-фильтра для %s (%v) — откат на Zero-Ping", flow, err)
		m.removeMapping(flow)
		flushFallback(pf)
		for _, aw := range assignedWaiters {
			m.removeMapping(aw.pf.flow)
			flushFallback(aw.pf)
		}
		for _, wpf := range fallbackWaiters {
			flushFallback(wpf)
		}
		return
	}

	flushAssigned := func(p *pendingFlow, e *activeNATEntry) {
		fn := p.sendFn
		if fn == nil {
			fn = sendFn
		}
		if fn == nil {
			return
		}
		for i, pp := range p.pkts {
			RewriteUDPSrcPort(pp.pkt, e.mappedPort)
			if m.api != nil {
				m.api.calcPacketChecksums(pp.pkt, &pp.addr)
			}
			reps := 0
			if i == 0 {
				reps = 3
			}
			fn(pp.pkt, pp.addr, false, reps)
		}
	}

	flushAssigned(pf, entry)
	for _, aw := range assignedWaiters {
		flushAssigned(aw.pf, aw.entry)
	}
	for _, wpf := range fallbackWaiters {
		flushFallback(wpf)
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
		lossPct := max(0, ((ecmpDiscordProbeCount-winner.replies)*100)/ecmpDiscordProbeCount)
		if len(assignedWaiters) > 0 {
			log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d -> чистый порт :%d (+%d сокет(а) на резервных ветках | %d мс, %d%% потерь | ответило %d/%d, разброс %d..%d мс)",
				procTag, srv.DstIP, srv.DstPort, entry.mappedPort, len(assignedWaiters), winner.avgMs, lossPct, len(results), totalTested, minMs, maxMs)
		} else {
			log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d -> чистый порт :%d (%d мс, %d%% потерь | ответило %d/%d, разброс %d..%d мс)",
				procTag, srv.DstIP, srv.DstPort, entry.mappedPort, winner.avgMs, lossPct, len(results), totalTested, minMs, maxMs)
		}
	}

	if !standbyAssigned {
		m.scheduleStandbyWarm(srv, 2*time.Second)
	}
}

func (m *ecmpManager) scheduleStandbyWarm(srv ecmpServerKey, delay time.Duration) {
	m.scheduleStandbyWarmOpts(srv, delay, false)
}

func (m *ecmpManager) scheduleStandbyWarmOpts(srv ecmpServerKey, delay time.Duration, emergency bool) {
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

		retryDelay := m.standbyRetryDelay
		if retryDelay <= 0 {
			retryDelay = ecmpStandbyWarmRetryDelay
		}

		for attempt := 0; attempt < ecmpStandbyWarmMaxAttempts; attempt++ {
			waitFor := delay
			if attempt > 0 {
				waitFor = retryDelay
			}
			if waitFor > 0 {
				timer := time.NewTimer(waitFor)
				select {
				case <-m.stopCh:
					timer.Stop()
					return
				case <-timer.C:
				}
			}

			// Skip warming if no active flow still uses this server
			m.mu.Lock()
			stillUsed := false
			var activeBestRTTMs int64
			for _, entry := range m.active {
				if entry.isGame || entry.flow.DstIP != srv.DstIP || entry.flow.DstPort != srv.DstPort {
					continue
				}
				stillUsed = true
				if entry.probeRTTMs > 0 && (activeBestRTTMs == 0 || entry.probeRTTMs < activeBestRTTMs) {
					activeBestRTTMs = entry.probeRTTMs
				}
			}
			if !stillUsed || m.stopped {
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()

			results, _ := m.runDiscordProbe(srv)
			if len(results) == 0 {
				continue
			}
			best := results[0]
			if emergency {
				minReplies := ecmpDiscordProbeCount
				if attempt == ecmpStandbyWarmMaxAttempts-1 {
					minReplies = ecmpDiscordProbeCount - 1
				}
				if best.replies < minReplies {
					closeProbeResults(results, -1, -1)
					continue
				}
			} else if best.replies < ecmpDiscordProbeCount || (activeBestRTTMs > 0 && best.avgMs > activeBestRTTMs+ecmpStandbyMaxRTTDeltaMs) {
				closeProbeResults(results, -1, -1)
				continue
			}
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
			return
		}
	}()
}

// StartGameProbeAndBind starts a non-blocking parallel ECMP probe inside 43000..43127 for a
// brand-new Tier-1 stateless game handshake (RakNet, Unreal, STUN, DTLS-HVR), buffering Packet #1
// and flushing it through the lowest-RTT 0%-loss port as soon as the probe finishes.
func (m *ecmpManager) StartGameProbeAndBind(flow FlowTuple, ownerExe string, proto GameHandshakeProto, reqPayload []byte, pkt []byte, addr wdAddress, sendFn ecmpOutboundSender) bool {
	m.mu.Lock()
	if m.stopped || m.activeGameProbes >= maxConcurrentGameProbes {
		m.mu.Unlock()
		return false
	}
	if _, already := m.pending[flow]; already {
		m.mu.Unlock()
		return false
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	payloadCopy := make([]byte, len(reqPayload))
	copy(payloadCopy, reqPayload)
	m.activeGameProbes++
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
		m.runGameInitialProbe(flow, ownerExe, proto, payloadCopy, sendFn)
	}()
	return true
}

func (m *ecmpManager) runGameInitialProbe(flow FlowTuple, ownerExe string, proto GameHandshakeProto, reqPayload []byte, sendFn ecmpOutboundSender) {
	defer func() {
		m.mu.Lock()
		if m.activeGameProbes > 0 {
			m.activeGameProbes--
		}
		m.mu.Unlock()
	}()
	srv := ecmpServerKey{DstIP: flow.DstIP, DstPort: flow.DstPort}
	results, totalTested := m.probeGameServer(srv, proto, reqPayload)

	// Keep flow in m.pending until promotion into m.active commits atomically under m.mu.
	if len(results) == 0 {
		m.mu.Lock()
		pf := m.pending[flow]
		delete(m.pending, flow)
		stopped := m.stopped
		if pf == nil || stopped {
			m.mu.Unlock()
			return
		}
		m.fallbackUntil[srv] = time.Now().Add(ecmpFallbackCooldown)
		shouldLog := m.shouldLogServerLocked(srv)
		m.mu.Unlock()
		if shouldLog {
			log.Printf("[gamefilter] ECMP Smart-Port: %s:%d (%s) не ответил на stateless-зонд — штатный 20-пакетный пробой",
				srv.DstIP, srv.DstPort, proto)
		}
		for i, pp := range pf.pkts {
			reps := 0
			if i < HandshakePacketsPerFlow {
				reps = FakesPerHandshakePacket
			}
			sendFn(pp.pkt, pp.addr, true, reps)
		}
		return
	}

	winner := results[0]
	closeProbeResults(results, 0, -1)

	// Drain any residual late probe datagram on winner's reservation socket before exposing it.
	if winner.cand != nil && winner.cand.conn != nil {
		var drain [2048]byte
		_ = winner.cand.conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
		for i := 0; i < 4; i++ {
			if _, _, derr := winner.cand.conn.ReadFromUDP(drain[:]); derr != nil {
				break
			}
		}
		_ = winner.cand.conn.SetReadDeadline(time.Time{})
	}

	entry := &activeNATEntry{
		flow:        flow,
		mappedPort:  winner.cand.port,
		reserveConn: winner.cand.conn,
		probeRTTMs:  winner.avgMs,
		isGame:      true,
		createdAt:   time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())

	m.mu.Lock()
	pf := m.pending[flow]
	delete(m.pending, flow)
	if pf == nil || m.stopped {
		m.mu.Unlock()
		_ = winner.cand.conn.Close()
		return
	}
	evicted := m.insertActiveLocked(entry)
	mappings := m.snapshotMappingsLocked()
	shouldLog := m.shouldLogServerLocked(srv)
	m.mu.Unlock()

	if err := m.syncInboundFilter(mappings); err != nil {
		log.Printf("[gamefilter] ECMP Smart-Port: ошибка inbound-фильтра для игры %s (%v) — откат на штатный пробой", flow, err)
		m.removeMapping(flow)
		for i, pp := range pf.pkts {
			reps := 0
			if i < HandshakePacketsPerFlow {
				reps = FakesPerHandshakePacket
			}
			sendFn(pp.pkt, pp.addr, true, reps)
		}
		return
	}
	for _, c := range evicted {
		_ = c.Close()
	}

	for i, pp := range pf.pkts {
		RewriteUDPSrcPort(pp.pkt, entry.mappedPort)
		if m.api != nil {
			m.api.calcPacketChecksums(pp.pkt, &pp.addr)
		}
		reps := 0
		if i == 0 {
			reps = 2
		}
		sendFn(pp.pkt, pp.addr, true, reps)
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
		sent := winner.sent
		if sent <= 0 {
			sent = ecmpGameProbeCount
		}
		lossPct := max(0, ((sent-winner.replies)*100)/sent)
		log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d (%s) -> чистый порт :%d (%d мс, разброс ветки %d..%d мс, %d%% потерь | ответило %d/%d, порты %d..%d мс)",
			procTag, srv.DstIP, srv.DstPort, proto, entry.mappedPort, winner.avgMs, winner.minMs, winner.maxMs, lossPct, len(results), totalTested, minMs, maxMs)
	}
}

// TryAssignOrWarmGameQoS provides zero-buffer ECMP Smart-Port pinning for Fortnite/Unreal
// UDPQoS (:22222) timestamped ping probes. Packet #1 is NEVER buffered: while the clean port
// warms once in the background, callers send Packet #1 immediately (0 ms wait). Subsequent
// ephemeral QoS sockets to the same server reuse the cached clean port immediately with a
// 250ms overlap guard so concurrent probes never cross replies.
func (m *ecmpManager) TryAssignOrWarmGameQoS(flow FlowTuple, ownerExe string, payload []byte) (*activeNATEntry, bool) {
	if m.api != nil && !m.Available() {
		return nil, false
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, false
	}
	if cur := m.qosEntries[flow.DstIP]; cur != nil {
		if last := m.qosLastUse[flow.DstIP]; !last.IsZero() && time.Since(last) < 250*time.Millisecond {
			m.mu.Unlock()
			return nil, false
		}
		now := time.Now()
		next := &activeNATEntry{
			flow:        flow,
			mappedPort:  cur.mappedPort,
			reserveConn: cur.reserveConn,
			probeRTTMs:  cur.probeRTTMs,
			isGame:      true,
			isQoS:       true,
			createdAt:   cur.createdAt,
		}
		next.lastSeen.Store(now.UnixNano())
		if m.api != nil {
			if err := m.syncInboundFilter([]NATMapping{{
				OrigSrcPort: next.flow.SrcPort,
				MappedPort:  next.mappedPort,
				DstIP:       next.flow.DstIP,
				DstPort:     next.flow.DstPort,
				ProbeRTTMs:  next.probeRTTMs,
			}}); err != nil {
				m.mu.Unlock()
				return nil, false
			}
		}
		m.qosEntries[flow.DstIP] = next
		m.qosLastUse[flow.DstIP] = now
		m.publishSnapshotsLocked()
		m.mu.Unlock()
		return next, true
	}

	if !m.qosWarming[flow.DstIP] && m.activeGameProbes < maxConcurrentGameProbes && !m.isServerFallbackLocked(flow.DstIP, flow.DstPort) {
		payloadCopy := make([]byte, len(payload))
		copy(payloadCopy, payload)
		m.qosWarming[flow.DstIP] = true
		m.activeGameProbes++
		m.wg.Add(1)
		m.mu.Unlock()
		go m.warmGameQoSPort(flow.DstIP, flow.DstPort, ownerExe, payloadCopy)
		return nil, false
	}
	m.mu.Unlock()
	return nil, false
}

func (m *ecmpManager) warmGameQoSPort(dstIP string, dstPort uint16, ownerExe string, payload []byte) {
	defer func() {
		m.mu.Lock()
		delete(m.qosWarming, dstIP)
		if m.activeGameProbes > 0 {
			m.activeGameProbes--
		}
		m.mu.Unlock()
		m.wg.Done()
	}()

	srv := ecmpServerKey{DstIP: dstIP, DstPort: dstPort}
	results, totalTested := m.probeGameServer(srv, ProtoUnreal, payload)
	if len(results) == 0 {
		m.mu.Lock()
		m.fallbackUntil[srv] = time.Now().Add(ecmpFallbackCooldown)
		m.mu.Unlock()
		return
	}

	winner := results[0]
	closeProbeResults(results, 0, -1)

	if winner.cand != nil && winner.cand.conn != nil {
		var drain [2048]byte
		_ = winner.cand.conn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
		for i := 0; i < 4; i++ {
			if _, _, derr := winner.cand.conn.ReadFromUDP(drain[:]); derr != nil {
				break
			}
		}
		_ = winner.cand.conn.SetReadDeadline(time.Time{})
	}

	now := time.Now()
	entry := &activeNATEntry{
		flow:        FlowTuple{DstIP: dstIP, DstPort: dstPort},
		mappedPort:  winner.cand.port,
		reserveConn: winner.cand.conn,
		probeRTTMs:  winner.avgMs,
		isGame:      true,
		isQoS:       true,
		createdAt:   now,
	}
	entry.lastSeen.Store(now.UnixNano())

	m.mu.Lock()
	if m.stopped || (m.api != nil && !m.Available()) {
		m.mu.Unlock()
		_ = winner.cand.conn.Close()
		return
	}
	var oldConn *net.UDPConn
	if old := m.qosEntries[dstIP]; old != nil && old.reserveConn != nil {
		oldConn = old.reserveConn
	}
	m.qosEntries[dstIP] = entry
	m.publishSnapshotsLocked()
	shouldLog := m.shouldLogServerLocked(srv)
	m.mu.Unlock()

	if oldConn != nil {
		_ = oldConn.Close()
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
		log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d (Unreal-QoS) -> чистый порт :%d (%d мс, разброс ветки %d..%d мс, 0%% потерь | без буферизации, ответило %d/%d, порты %d..%d мс)",
			procTag, srv.DstIP, srv.DstPort, entry.mappedPort, winner.avgMs, winner.minMs, winner.maxMs, len(results), totalTested, minMs, maxMs)
	}
}

type firstReplyRace struct {
	flow         FlowTuple
	ownerExe     string
	proto        GameHandshakeProto
	reqLen       int
	reqPrefix    [8]byte
	reqPrefixLen int
	startedAt    time.Time
	cands        []*probeCandidate
	sendFn       ecmpOutboundSender

	winnerPort atomic.Uint32 // 0 = undecided, 0xFFFFFFFF = timed out/stopped, else winning mapped port
	promoted   atomic.Bool   // true only once insertActiveLocked took ownership of winning conn
	wonCh      chan struct{}

	statMu       sync.Mutex
	winRTTMs     int64
	rspLen       int
	rspPrefix    [8]byte
	rspPrefixLen int
	repliedRTTs  map[uint16]int64
}

// StartFirstReplyRaceAndBind implements experimental First-Reply Live-Replay ECMP Smart-Port
// for Roblox's encrypted RbxTransportRnaExp UDP join Packet #1: clones Packet #1 across up to 16
// strided reserved ports (43000..43127), promotes the FIRST replying port synchronously on inbound arrival,
// rewrites dstPort back to flow.SrcPort, and silently drops late replies from the losing ports.
func (m *ecmpManager) StartFirstReplyRaceAndBind(flow FlowTuple, ownerExe string, proto GameHandshakeProto, reqPayload []byte, pkt []byte, addr wdAddress, sendFn ecmpOutboundSender) bool {
	m.mu.Lock()
	if m.stopped || m.activeGameProbes >= maxConcurrentGameProbes {
		m.mu.Unlock()
		return false
	}
	if _, already := m.pending[flow]; already {
		m.mu.Unlock()
		return false
	}
	if _, exists := m.active[flow]; exists {
		m.mu.Unlock()
		return false
	}
	m.mu.Unlock()

	cands := m.bindGameCandidateSockets(ecmpRobloxRaceCandidates)
	if len(cands) == 0 {
		return false
	}

	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	race := &firstReplyRace{
		flow:        flow,
		ownerExe:    ownerExe,
		proto:       proto,
		reqLen:      len(reqPayload),
		startedAt:   time.Now(),
		cands:       cands,
		sendFn:      sendFn,
		wonCh:       make(chan struct{}, 1),
		repliedRTTs: make(map[uint16]int64, len(cands)),
	}
	race.reqPrefixLen = min(8, len(reqPayload))
	copy(race.reqPrefix[:], reqPayload[:race.reqPrefixLen])

	m.mu.Lock()
	if m.stopped || m.activeGameProbes >= maxConcurrentGameProbes || m.pending[flow] != nil || m.active[flow] != nil {
		m.mu.Unlock()
		for _, c := range cands {
			_ = c.conn.Close()
		}
		return false
	}
	m.activeGameProbes++
	m.pending[flow] = &pendingFlow{
		flow:      flow,
		ownerExe:  ownerExe,
		pkts:      []pendingPacket{{pkt: cp, addr: addr}},
		startedAt: race.startedAt,
	}
	for _, c := range cands {
		m.racePorts[natInKey{
			SrcIP:         flow.DstIP,
			SrcPort:       flow.DstPort,
			MappedDstPort: c.port,
		}] = race
	}
	m.publishRaceSnapshotLocked()
	m.wg.Add(1)
	m.mu.Unlock()

	go m.runFirstReplyRaceWaiter(race, cp, addr)
	return true
}

func (m *ecmpManager) removeRaceKeysLocked(race *firstReplyRace) {
	changed := false
	for _, c := range race.cands {
		k := natInKey{
			SrcIP:         race.flow.DstIP,
			SrcPort:       race.flow.DstPort,
			MappedDstPort: c.port,
		}
		if cur := m.racePorts[k]; cur == race {
			delete(m.racePorts, k)
			changed = true
		}
	}
	if changed {
		m.publishRaceSnapshotLocked()
	}
}

func (m *ecmpManager) runFirstReplyRaceWaiter(race *firstReplyRace, origPkt []byte, origAddr wdAddress) {
	defer func() {
		m.mu.Lock()
		if m.activeGameProbes > 0 {
			m.activeGameProbes--
		}
		m.mu.Unlock()
		m.wg.Done()
	}()

	// Emit all 16 live race clones immediately with 0ms stagger and 1 lightweight TSPU fake per port.
	for _, c := range race.cands {
		clone := make([]byte, len(origPkt))
		copy(clone, origPkt)
		cAddr := origAddr
		RewriteUDPSrcPort(clone, c.port)
		if m.api != nil {
			m.api.calcPacketChecksums(clone, &cAddr)
		}
		race.sendFn(clone, cAddr, true, 1)
	}

	finishWon := func() {
		drainTimer := time.NewTimer(ecmpFirstReplyDrainWindow)
		defer drainTimer.Stop()
		select {
		case <-drainTimer.C:
		case <-m.stopCh:
		}

		winPort := uint16(race.winnerPort.Load())
		keepWinner := race.promoted.Load()

		m.mu.Lock()
		m.removeRaceKeysLocked(race)
		m.mu.Unlock()

		for _, c := range race.cands {
			if keepWinner && c.port == winPort {
				continue
			}
			_ = c.conn.Close()
		}

		if !keepWinner {
			return
		}
		race.statMu.Lock()
		replied := len(race.repliedRTTs)
		var minMs, maxMs int64
		first := true
		for _, v := range race.repliedRTTs {
			if first {
				minMs, maxMs = v, v
				first = false
			} else {
				if v < minMs {
					minMs = v
				}
				if v > maxMs {
					maxMs = v
				}
			}
		}
		winRTT := race.winRTTMs
		reqLen := race.reqLen
		reqHex := race.reqPrefix[:race.reqPrefixLen]
		rspLen := race.rspLen
		rspHex := race.rspPrefix[:race.rspPrefixLen]
		race.statMu.Unlock()

		procTag := ""
		if race.ownerExe != "" {
			procTag = "[" + race.ownerExe + "] "
		}
		log.Printf("[gamefilter] ECMP Smart-Port %s%s:%d (%s) -> чистый порт :%d (%d мс, 0%% потерь | ответило %d/%d, порты %d..%d мс | req=%dB [%x] rsp=%dB [%x])",
			procTag, race.flow.DstIP, race.flow.DstPort, race.proto, winPort, winRTT, replied, len(race.cands), minMs, maxMs, reqLen, reqHex, rspLen, rspHex)
	}

	timer := time.NewTimer(ecmpFirstReplyTimeout)
	defer timer.Stop()

	select {
	case <-race.wonCh:
		finishWon()
	case <-timer.C:
		if wp := race.winnerPort.Load(); wp != 0 && wp != 0xFFFFFFFF {
			finishWon()
			return
		}
		if !race.winnerPort.CompareAndSwap(0, 0xFFFFFFFF) {
			finishWon()
			return
		}

		srv := ecmpServerKey{DstIP: race.flow.DstIP, DstPort: race.flow.DstPort}
		m.mu.Lock()
		m.removeRaceKeysLocked(race)
		pf := m.pending[race.flow]
		delete(m.pending, race.flow)
		m.fallbackUntil[srv] = time.Now().Add(ecmpFallbackCooldown)
		m.mu.Unlock()

		for _, c := range race.cands {
			_ = c.conn.Close()
		}

		log.Printf("[gamefilter] ECMP Smart-Port: %s:%d (%s) не ответил за %d мс — штатный 20-пакетный пробой",
			srv.DstIP, srv.DstPort, race.proto, ecmpFirstReplyTimeout.Milliseconds())

		if pf != nil {
			for i, pp := range pf.pkts {
				reps := 0
				if i < HandshakePacketsPerFlow {
					reps = FakesPerHandshakePacket
				}
				race.sendFn(pp.pkt, pp.addr, true, reps)
			}
		}
	case <-m.stopCh:
		race.winnerPort.CompareAndSwap(0, 0xFFFFFFFF)
		winPort := uint16(race.winnerPort.Load())
		keepWinner := race.promoted.Load()
		m.mu.Lock()
		m.removeRaceKeysLocked(race)
		delete(m.pending, race.flow)
		m.mu.Unlock()
		for _, c := range race.cands {
			if keepWinner && c.port == winPort {
				continue
			}
			_ = c.conn.Close()
		}
	}
}

func (m *ecmpManager) promoteFirstReplyWinner(race *firstReplyRace, winPort uint16, rttMs int64) ([]pendingPacket, []*net.UDPConn) {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return nil, nil
	}
	var winConn *net.UDPConn
	for _, c := range race.cands {
		if c.port == winPort {
			winConn = c.conn
			break
		}
	}
	pf := m.pending[race.flow]
	delete(m.pending, race.flow)
	entry := &activeNATEntry{
		flow:        race.flow,
		mappedPort:  winPort,
		reserveConn: winConn,
		probeRTTMs:  rttMs,
		isGame:      true,
		createdAt:   time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())
	evicted := m.insertActiveLocked(entry)
	race.promoted.Store(true)
	m.mu.Unlock()

	if pf != nil && len(pf.pkts) > 1 {
		return pf.pkts[1:], evicted
	}
	return nil, evicted
}

func (m *ecmpManager) bindGameCandidateSockets(count int) []*probeCandidate {
	span := int(GameECMPPortMax-GameECMPPortMin) + 1
	if span <= 0 || count <= 0 {
		return nil
	}
	var seed [1]byte
	_, _ = rand.Read(seed[:])

	m.mu.Lock()
	used := make(map[uint16]bool, len(m.active)+len(m.qosEntries)+len(m.standby)+len(m.probePorts))
	for _, e := range m.active {
		used[e.mappedPort] = true
	}
	for _, e := range m.qosEntries {
		if e != nil {
			used[e.mappedPort] = true
		}
	}
	for _, sb := range m.standby {
		if sb != nil {
			used[sb.port] = true
		}
	}
	for p := range m.probePorts {
		used[p] = true
	}
	for k := range m.racePorts {
		used[k.MappedDstPort] = true
	}
	startOff := int((int(m.gamePortCursor) + int(seed[0])) % span)
	m.gamePortCursor += uint32(count + 7)
	m.mu.Unlock()

	stride := 7
	if span%stride == 0 {
		stride = 1
	}
	cands := make([]*probeCandidate, 0, count)
	for scanned := 0; scanned < span && len(cands) < count; scanned++ {
		port := GameECMPPortMin + uint16((startOff+scanned*stride)%span)
		if used[port] {
			continue
		}
		conn, err := netif.ListenBoundUDP4(int(port), m.opts.BoundIfIndex)
		if err != nil {
			continue
		}
		used[port] = true
		cands = append(cands, &probeCandidate{
			slot: uint8(len(cands) & 0x3F),
			port: port,
			conn: conn,
		})
	}
	return cands
}

// probeRakNetPing races ecmpRakNetPingCount correlated ID_UNCONNECTED_PING (0x01) probes per
// candidate socket and matches each 0x1C pong by its echoed probe index (eliminating RTT shift
// when probe #0 is dropped). If no candidate answers within ecmpRakNetPingDetectTimeout, it returns
// nil WITHOUT closing cands so probeGameServer can fall back seamlessly to 0x05 OCR1.
func (m *ecmpManager) probeRakNetPing(remote *net.UDPAddr, cands []*probeCandidate) []probeResult {
	resCh := make(chan probeResult, len(cands))
	hardDeadline := time.Now().Add(ecmpRakNetPingHardTimeout)

	var probeWG sync.WaitGroup
	for idx, c := range cands {
		probeWG.Add(1)
		go func(i int, cand *probeCandidate) {
			defer probeWG.Done()
			if i > 0 {
				select {
				case <-m.stopCh:
					resCh <- probeResult{cand: cand, sent: ecmpRakNetPingCount}
					return
				case <-time.After(time.Duration(i*4) * time.Millisecond):
				}
			}
			_ = cand.conn.SetReadDeadline(hardDeadline)

			var sentNano [ecmpRakNetPingCount]atomic.Int64
			sentNano[0].Store(time.Now().UnixNano())
			if _, err := cand.conn.WriteToUDP(BuildRakNetUnconnectedPing(cand.slot, 0), remote); err != nil {
				resCh <- probeResult{cand: cand, sent: ecmpRakNetPingCount}
				return
			}

			probeDone := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				for s := 1; s < ecmpRakNetPingCount; s++ {
					select {
					case <-m.stopCh:
						return
					case <-probeDone:
						return
					case <-time.After(ecmpRakNetPingSpacing):
					}
					sentNano[s].Store(time.Now().UnixNano())
					_, _ = cand.conn.WriteToUDP(BuildRakNetUnconnectedPing(cand.slot, s), remote)
				}
			}()

			buf := make([]byte, 2048)
			var seen [ecmpRakNetPingCount]bool
			var rtts [ecmpRakNetPingCount]int64
			gotCnt := 0
			for gotCnt < ecmpRakNetPingCount {
				n, fromAddr, err := cand.conn.ReadFromUDP(buf)
				if err != nil {
					if isUDPMsgSizeErr(err) {
						continue
					}
					break
				}
				if fromAddr == nil || !fromAddr.IP.Equal(remote.IP) {
					continue
				}
				pIdx, ok := ParseRakNetUnconnectedPong(buf[:n], cand.slot)
				if !ok || pIdx < 0 || pIdx >= ecmpRakNetPingCount || seen[pIdx] {
					continue
				}
				seen[pIdx] = true
				baseNano := sentNano[pIdx].Load()
				if baseNano <= 0 {
					continue
				}
				rtts[pIdx] = max(int64(1), time.Since(time.Unix(0, baseNano)).Milliseconds())
				gotCnt++
			}
			close(probeDone)
			<-sendDone

			out := probeResult{cand: cand, sent: ecmpRakNetPingCount, replies: gotCnt}
			if gotCnt > 0 {
				var samples []int64
				for s := 1; s < ecmpRakNetPingCount; s++ {
					if seen[s] {
						samples = append(samples, rtts[s])
					}
				}
				if len(samples) == 0 && seen[0] {
					samples = append(samples, rtts[0])
				}
				if len(samples) > 0 {
					var sum int64
					minV, maxV := samples[0], samples[0]
					for _, v := range samples {
						sum += v
						if v < minV {
							minV = v
						}
						if v > maxV {
							maxV = v
						}
					}
					out.avgMs = sum / int64(len(samples))
					out.minMs = minV
					out.maxMs = maxV
					out.jitterMs = maxV - minV
					out.scoreMs = out.maxMs + out.jitterMs
				}
			}
			resCh <- out
		}(idx, c)
	}

	var good []probeResult
	var failed []*probeCandidate
	anyReply := false
	fullCount := 0
	fastFullCount := 0
	received := 0

	detectTimer := time.NewTimer(ecmpRakNetPingDetectTimeout)
	defer detectTimer.Stop()
	var detectCh <-chan time.Time = detectTimer.C

	var graceTimer <-chan time.Time
	deadlineTimer := time.NewTimer(ecmpRakNetPingHardTimeout)
	defer deadlineTimer.Stop()

collectLoop:
	for received < len(cands) {
		select {
		case <-m.stopCh:
			break collectLoop
		case r := <-resCh:
			received++
			if r.replies > 0 {
				if !anyReply {
					anyReply = true
					detectTimer.Stop()
					detectCh = nil
				}
				good = append(good, r)
				if r.replies >= ecmpRakNetPingCount {
					fullCount++
					if r.avgMs <= ecmpRakNetEarlyGraceThresholdMs {
						fastFullCount++
					}
					if (fastFullCount >= 3 || fullCount >= 6) && graceTimer == nil {
						graceTimer = time.After(35 * time.Millisecond)
					}
				}
			} else {
				failed = append(failed, r.cand)
			}
		case <-detectCh:
			if !anyReply {
				break collectLoop
			}
		case <-graceTimer:
			break collectLoop
		case <-deadlineTimer.C:
			break collectLoop
		}
	}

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

	for len(resCh) > 0 {
		r := <-resCh
		if r.replies > 0 {
			good = append(good, r)
		} else {
			failed = append(failed, r.cand)
		}
	}

	if len(good) == 0 {
		for _, c := range cands {
			_ = c.conn.SetReadDeadline(time.Time{})
		}
		return nil
	}

	for _, c := range failed {
		_ = c.conn.Close()
	}
	for _, g := range good {
		_ = g.cand.conn.SetReadDeadline(time.Time{})
	}

	sort.Slice(good, func(i, j int) bool {
		if good[i].replies != good[j].replies {
			return good[i].replies > good[j].replies
		}
		if good[i].scoreMs != good[j].scoreMs {
			return good[i].scoreMs < good[j].scoreMs
		}
		if good[i].avgMs != good[j].avgMs {
			return good[i].avgMs < good[j].avgMs
		}
		return good[i].minMs < good[j].minMs
	})
	return good
}

// probeGameServer opens up to ecmpProbeCandidates (or ecmpRakNetProbeCandidates for RakNet)
// local UDP sockets strictly inside 43000..43127, runs correlated 0x01->0x1C UnconnectedPing first
// for ProtoRakNet (falling back cleanly to 0x05 OCR1 if disabled), and ranks candidates best-first
// by reply count then (maxMs + jitterMs) so a flat low-jitter branch beats an oscillating branch.
func (m *ecmpManager) probeGameServer(srv ecmpServerKey, proto GameHandshakeProto, reqPayload []byte) ([]probeResult, int) {
	dstIP := net.ParseIP(srv.DstIP).To4()
	if dstIP == nil || srv.DstPort == 0 || len(reqPayload) == 0 {
		return nil, 0
	}
	remote := &net.UDPAddr{IP: dstIP, Port: int(srv.DstPort)}

	candCount := ecmpProbeCandidates
	if proto == ProtoRakNet {
		candCount = ecmpRakNetProbeCandidates
	}
	cands := m.bindGameCandidateSockets(candCount)
	if len(cands) == 0 {
		return nil, 0
	}

	m.mu.Lock()
	for _, c := range cands {
		m.probePorts[c.port] = probeKindGame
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

	if proto == ProtoRakNet {
		if good := m.probeRakNetPing(remote, cands); len(good) > 0 {
			return good, len(cands)
		}
		if m.stopping.Load() {
			for _, c := range cands {
				_ = c.conn.Close()
			}
			return nil, len(cands)
		}
		select {
		case <-m.stopCh:
			for _, c := range cands {
				_ = c.conn.Close()
			}
			return nil, len(cands)
		default:
		}
	}

	resCh := make(chan probeResult, len(cands))
	startAt := time.Now()
	hardDeadline := startAt.Add(ecmpGameProbeHardTimeout)

	var probeWG sync.WaitGroup
	for idx, c := range cands {
		probeWG.Add(1)
		go func(i int, cand *probeCandidate) {
			defer probeWG.Done()
			if i > 0 {
				select {
				case <-m.stopCh:
					resCh <- probeResult{cand: cand, sent: ecmpGameProbeCount}
					return
				case <-time.After(time.Duration(i*6) * time.Millisecond):
				}
			}
			_ = cand.conn.SetReadDeadline(hardDeadline)

			var sentNano [ecmpGameProbeCount]atomic.Int64
			t1 := time.Now()
			sentNano[0].Store(t1.UnixNano())
			if _, err := cand.conn.WriteToUDP(reqPayload, remote); err != nil {
				resCh <- probeResult{cand: cand, sent: ecmpGameProbeCount}
				return
			}

			probeDone := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				for s := 1; s < ecmpGameProbeCount; s++ {
					select {
					case <-m.stopCh:
						return
					case <-probeDone:
						return
					case <-time.After(ecmpGameProbeSpacing):
					}
					sentNano[s].Store(time.Now().UnixNano())
					_, _ = cand.conn.WriteToUDP(reqPayload, remote)
				}
			}()

			buf := make([]byte, 2048)
			var rtts [ecmpGameProbeCount]int64
			gotCnt := 0
			for gotCnt < ecmpGameProbeCount {
				n, fromAddr, err := cand.conn.ReadFromUDP(buf)
				if err != nil {
					if isUDPMsgSizeErr(err) {
						continue
					}
					break
				}
				if fromAddr == nil || !fromAddr.IP.Equal(remote.IP) {
					continue
				}
				if !ValidateGameStatelessReply(proto, reqPayload, buf[:n]) {
					continue
				}
				now := time.Now()
				baseNano := sentNano[gotCnt].Load()
				var base time.Time
				if baseNano > 0 {
					base = time.Unix(0, baseNano)
				} else {
					base = t1.Add(time.Duration(gotCnt) * ecmpGameProbeSpacing)
				}
				rtts[gotCnt] = max(int64(1), now.Sub(base).Milliseconds())
				gotCnt++
			}
			close(probeDone)
			<-sendDone

			out := probeResult{cand: cand, sent: ecmpGameProbeCount, replies: gotCnt}
			if gotCnt > 0 {
				samples := rtts[0:1]
				if gotCnt >= 2 {
					// Probe #1 carried ACTIVE_GAME_UDP fakes; probes #2..#4 ran with 0 fakes -> pure wire RTTs.
					samples = rtts[1:gotCnt]
				}
				var sum int64
				minV, maxV := samples[0], samples[0]
				for _, v := range samples {
					sum += v
					if v < minV {
						minV = v
					}
					if v > maxV {
						maxV = v
					}
				}
				out.avgMs = sum / int64(len(samples))
				out.minMs = minV
				out.maxMs = maxV
				out.jitterMs = maxV - minV
				out.scoreMs = out.maxMs + out.jitterMs
			}
			resCh <- out
		}(idx, c)
	}

	var good []probeResult
	var failed []*probeCandidate
	fullCount := 0
	received := 0

	var graceTimer <-chan time.Time
	deadlineTimer := time.NewTimer(ecmpGameProbeHardTimeout)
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
				if r.replies >= ecmpGameProbeCount {
					fullCount++
					if fullCount == 3 && graceTimer == nil {
						graceTimer = time.After(35 * time.Millisecond)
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
	for _, g := range good {
		_ = g.cand.conn.SetReadDeadline(time.Time{})
	}

	sort.Slice(good, func(i, j int) bool {
		if good[i].replies != good[j].replies {
			return good[i].replies > good[j].replies
		}
		if good[i].scoreMs != good[j].scoreMs {
			return good[i].scoreMs < good[j].scoreMs
		}
		if good[i].avgMs != good[j].avgMs {
			return good[i].avgMs < good[j].avgMs
		}
		return good[i].minMs < good[j].minMs
	})
	return good, len(cands)
}

// probeServer opens up to ecmpDiscordProbeCandidates local UDP sockets in parallel, sends
// ecmpDiscordProbeCount Discord IP Discovery ("echo") requests on each, tolerates oversized
// 1200B QUIC replies without aborting, and returns surviving candidates sorted best-first by
// reply count then (maxMs + jitterMs). Caller owns closing the net.UDPConn of every returned probeResult!
func (m *ecmpManager) probeServer(srv ecmpServerKey) ([]probeResult, int) {
	dstIP := net.ParseIP(srv.DstIP).To4()
	if dstIP == nil || srv.DstPort == 0 {
		return nil, 0
	}
	remote := &net.UDPAddr{IP: dstIP, Port: int(srv.DstPort)}

	cands := make([]*probeCandidate, 0, ecmpDiscordProbeCandidates)
	for i := 0; i < ecmpDiscordProbeCandidates; i++ {
		conn, err := netif.ListenBoundUDP4(0, m.opts.BoundIfIndex)
		if err != nil {
			continue
		}
		lp := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
		slot := uint8(i & 0x1F)
		cand := &probeCandidate{
			slot: slot,
			port: lp,
			conn: conn,
		}
		for s := 0; s < ecmpDiscordProbeCount; s++ {
			cand.ssrcs[s] = discordProbeSSRC(slot, s)
		}
		cands = append(cands, cand)
	}
	if len(cands) == 0 {
		return nil, 0
	}

	// Register probe ports so outbound runLoop injects lightweight TSPU fakes for them
	m.mu.Lock()
	for _, c := range cands {
		m.probePorts[c.port] = probeKindDiscord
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

			ssrcs := cand.ssrcs
			var reqs [ecmpDiscordProbeCount][]byte
			for i := 0; i < ecmpDiscordProbeCount; i++ {
				reqs[i] = BuildDiscordDiscoveryRequest(ssrcs[i])
			}

			var sentNano [ecmpDiscordProbeCount]atomic.Int64
			t1 := time.Now()
			sentNano[0].Store(t1.UnixNano())
			if _, err := cand.conn.WriteToUDP(reqs[0], remote); err != nil {
				resCh <- probeResult{cand: cand}
				return
			}

			probeDone := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				for s := 1; s < ecmpDiscordProbeCount; s++ {
					select {
					case <-m.stopCh:
						return
					case <-probeDone:
						return
					case <-time.After(ecmpProbeSpacing):
					}
					sentNano[s].Store(time.Now().UnixNano())
					_, _ = cand.conn.WriteToUDP(reqs[s], remote)
				}
			}()

			buf := make([]byte, 2048)
			var got [ecmpDiscordProbeCount]bool
			var rtts [ecmpDiscordProbeCount]int64
			gotCnt := 0
			for gotCnt < ecmpDiscordProbeCount {
				n, fromAddr, err := cand.conn.ReadFromUDP(buf)
				if err != nil {
					if isUDPMsgSizeErr(err) {
						continue
					}
					break
				}
				if fromAddr == nil || !fromAddr.IP.Equal(remote.IP) {
					continue
				}
				now := time.Now()
				reply := buf[:n]
				for s := 0; s < ecmpDiscordProbeCount; s++ {
					if got[s] || !IsDiscordDiscoveryResponse(reply, ssrcs[s]) {
						continue
					}
					got[s] = true
					gotCnt++
					baseNano := sentNano[s].Load()
					var base time.Time
					if baseNano > 0 {
						base = time.Unix(0, baseNano)
					} else {
						base = t1.Add(time.Duration(s) * ecmpProbeSpacing)
					}
					rtts[s] = max(int64(1), now.Sub(base).Milliseconds())
					break
				}
			}
			close(probeDone)
			<-sendDone

			out := probeResult{cand: cand, replies: gotCnt}
			if gotCnt > 0 {
				var sum int64
				var minV, maxV int64
				first := true
				for s := 0; s < ecmpDiscordProbeCount; s++ {
					if !got[s] {
						continue
					}
					v := rtts[s]
					sum += v
					if first {
						minV, maxV = v, v
						first = false
					} else {
						if v < minV {
							minV = v
						}
						if v > maxV {
							maxV = v
						}
					}
				}
				out.avgMs = sum / int64(gotCnt)
				out.minMs = minV
				out.maxMs = maxV
				out.jitterMs = maxV - minV
				out.scoreMs = out.maxMs + out.jitterMs
			}
			resCh <- out
		}(c)
	}

	var good []probeResult
	var failed []*probeCandidate
	fullCount := 0
	fastFullCount := 0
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
				if r.replies >= ecmpDiscordProbeCount {
					fullCount++
					if r.avgMs <= ecmpDiscordEarlyGraceThresholdMs {
						fastFullCount++
					}
					if graceTimer == nil && (fastFullCount >= 3 || fullCount >= 6) {
						graceTimer = time.After(30 * time.Millisecond)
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

	// Sort: 3/3 replies (0% loss) strictly before 2/3 & 1/3, then lowest (maxMs + jitterMs)
	sort.Slice(good, func(i, j int) bool {
		if good[i].replies != good[j].replies {
			return good[i].replies > good[j].replies
		}
		if good[i].scoreMs != good[j].scoreMs {
			return good[i].scoreMs < good[j].scoreMs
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

func closeProbeResultsSet(results []probeResult, keep map[int]bool) {
	for i, r := range results {
		if keep[i] {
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
	outMap := make(map[FlowTuple]*activeNATEntry, len(m.active)+len(m.qosEntries))
	inMap := make(map[natInKey]*activeNATEntry, len(m.active)+len(m.qosEntries))
	for k, v := range m.active {
		outMap[k] = v
		inMap[natInKey{
			SrcIP:         v.flow.DstIP,
			SrcPort:       v.flow.DstPort,
			MappedDstPort: v.mappedPort,
		}] = v
	}
	for _, v := range m.qosEntries {
		if v == nil || v.flow.SrcPort == 0 {
			continue
		}
		outMap[v.flow] = v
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
	cp := make(map[uint16]uint8, len(m.probePorts))
	for p, k := range m.probePorts {
		cp[p] = k
	}
	m.probeSnap.Store(&cp)
}

func (m *ecmpManager) publishRaceSnapshotLocked() {
	cp := make(map[natInKey]*firstReplyRace, len(m.racePorts))
	for k, v := range m.racePorts {
		cp[k] = v
	}
	m.raceSnap.Store(&cp)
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
		m.inMu.Lock()
		if m.inHandle == h {
			m.inHandle = syscall.InvalidHandle
			m.inDone = nil
		}
		m.inMu.Unlock()
		if m.api != nil {
			m.api.closeHandle(h)
		}
		close(done)
		m.wg.Done()
	}()

	if m.api == nil {
		return
	}

	buf := make([]byte, 65536)
	consecutiveErrs := 0
	for {
		var addr wdAddress
		n, ok := m.api.recvPacket(h, buf, &addr)
		if !ok || n <= 0 {
			if m.stopping.Load() {
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= 50 {
				log.Printf("[gamefilter] ECMP inbound loop завершился серией ошибок (%d подряд) — очистка NAT для мгновенного отката на Zero-Ping", consecutiveErrs)
				m.clearAllMappingsOnFatalInbound()
				return
			}
			select {
			case <-m.stopCh:
				return
			case <-time.After(5 * time.Millisecond):
			}
			continue
		}
		consecutiveErrs = 0
		pkt := buf[:n]
		m.handleInboundPacket(pkt, &addr, func(out []byte, outAddr *wdAddress) {
			m.api.sendPacket(h, out, outAddr)
		})
	}
}

func (m *ecmpManager) clearAllMappingsOnFatalInbound() {
	var toClose []*net.UDPConn
	m.mu.Lock()
	for k, e := range m.active {
		if e != nil && e.reserveConn != nil {
			toClose = append(toClose, e.reserveConn)
		}
		delete(m.active, k)
	}
	for k, qe := range m.qosEntries {
		if qe != nil && qe.reserveConn != nil {
			toClose = append(toClose, qe.reserveConn)
		}
		delete(m.qosEntries, k)
	}
	clear(m.qosLastUse)
	for _, r := range m.racePorts {
		if r != nil {
			r.winnerPort.CompareAndSwap(0, 0xFFFFFFFF)
			for _, c := range r.cands {
				if c != nil && c.conn != nil {
					toClose = append(toClose, c.conn)
				}
			}
		}
	}
	clear(m.racePorts)
	m.publishSnapshotsLocked()
	m.publishRaceSnapshotLocked()
	m.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

func (m *ecmpManager) handleInboundPacket(pkt []byte, addr *wdAddress, sendFn func([]byte, *wdAddress)) {
	srcIP, _, srcPort, dstPort, _, valid := ParseIPv4UDP(pkt)
	if !valid {
		sendFn(pkt, addr)
		return
	}

	inKey := natInKey{
		SrcIP:         srcIP.String(),
		SrcPort:       srcPort,
		MappedDstPort: dstPort,
	}

	inMap := m.inSnap.Load()
	if inMap != nil {
		if entry := (*inMap)[inKey]; entry != nil {
			// Drop delayed Kordon echo probe replies and stray QUIC v1 Long Header replies
			// (triggered by ACTIVE_DISCORD_UDP.bin) on an already-promoted Discord NAT port.
			if !entry.isGame && (IsKordonProbeDiscoveryResponse(pkt) || IsInboundQUICLongHeader(pkt)) {
				return
			}
			if entry.isGame && IsKordonRakNetProbeReply(pkt) {
				return
			}
			if recovered, attempts := entry.noteInbound(time.Now().UnixNano()); recovered && !entry.isGame {
				log.Printf("[gamefilter] Discord Voice/Stream %s:%d (порт :%d): входящие UDP восстановились после повторного пробоя #%d",
					entry.flow.DstIP, entry.flow.DstPort, entry.mappedPort, attempts)
			}
			RewriteUDPDstPort(pkt, entry.flow.SrcPort)
			if m.api != nil {
				m.api.calcPacketChecksums(pkt, addr)
			}
			sendFn(pkt, addr)
			return
		}
	}

	if rMap := m.raceSnap.Load(); rMap != nil {
		if race := (*rMap)[inKey]; race != nil {
			rttMs := max(int64(1), time.Since(race.startedAt).Milliseconds())
			race.statMu.Lock()
			if _, seen := race.repliedRTTs[dstPort]; !seen {
				race.repliedRTTs[dstPort] = rttMs
			}
			race.statMu.Unlock()

			if race.winnerPort.CompareAndSwap(0, uint32(dstPort)) {
				ihl := int(pkt[0]&0x0F) * 4
				end := len(pkt)
				if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
					end = ipTotal
				}
				if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
					end = ihl + udpLen
				}
				payload := pkt[ihl+8 : end]
				race.statMu.Lock()
				race.winRTTMs = rttMs
				race.rspLen = len(payload)
				race.rspPrefixLen = min(8, len(payload))
				copy(race.rspPrefix[:], payload[:race.rspPrefixLen])
				race.statMu.Unlock()

				extraPkts, evicted := m.promoteFirstReplyWinner(race, dstPort, rttMs)
				select {
				case race.wonCh <- struct{}{}:
				default:
				}
				RewriteUDPDstPort(pkt, race.flow.SrcPort)
				if m.api != nil {
					m.api.calcPacketChecksums(pkt, addr)
				}
				sendFn(pkt, addr)
				for _, c := range evicted {
					_ = c.Close()
				}
				if len(extraPkts) > 0 && race.sendFn != nil {
					m.wg.Add(1)
					go func() {
						defer m.wg.Done()
						for _, pp := range extraPkts {
							RewriteUDPSrcPort(pp.pkt, dstPort)
							if m.api != nil {
								m.api.calcPacketChecksums(pp.pkt, &pp.addr)
							}
							race.sendFn(pp.pkt, pp.addr, true, 0)
						}
					}()
				}
				return
			}
			if race.winnerPort.Load() == uint32(dstPort) {
				RewriteUDPDstPort(pkt, race.flow.SrcPort)
				if m.api != nil {
					m.api.calcPacketChecksums(pkt, addr)
				}
				sendFn(pkt, addr)
				return
			}
			// Losing port (or timed-out sentinel 0xFFFFFFFF): drop silently so client never sees it.
			return
		}
	}

	sendFn(pkt, addr)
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
		closedGrace := 8 * time.Second
		maxIdle := 90 * time.Second
		if entry.isGame {
			closedGrace = 10 * time.Second
			maxIdle = 120 * time.Second
		}
		if (socketClosed && idle > closedGrace) || idle > maxIdle {
			if entry.reserveConn != nil {
				toClose = append(toClose, entry.reserveConn)
			}
			delete(m.active, flow)
			changed = true
		}
	}

	// Expire standby sockets whose server has no active flows or exceeded TTL
	activeSrvs := make(map[ecmpServerKey]bool, len(m.active))
	activeDiscordSrvs := make(map[ecmpServerKey]bool, len(m.active))
	activeMatchIPs := make(map[string]bool, len(m.active))
	for _, entry := range m.active {
		srv := ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort}
		activeSrvs[srv] = true
		if entry.isGame && !entry.isQoS {
			activeMatchIPs[entry.flow.DstIP] = true
		} else if !entry.isGame {
			idle := now.Sub(time.Unix(0, entry.lastSeen.Load()))
			if idle < 30*time.Second {
				activeDiscordSrvs[srv] = true
			}
		}
	}
	for dstIP, qe := range m.qosEntries {
		if qe == nil {
			delete(m.qosEntries, dstIP)
			delete(m.qosLastUse, dstIP)
			continue
		}
		idle := now.Sub(time.Unix(0, qe.lastSeen.Load()))
		if !activeMatchIPs[dstIP] && idle > 60*time.Second {
			if qe.reserveConn != nil {
				toClose = append(toClose, qe.reserveConn)
			}
			delete(m.qosEntries, dstIP)
			delete(m.qosLastUse, dstIP)
			changed = true
		}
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

	// Silently refresh standby ECMP ports every 60s for active Discord calls so reconnects/screen-shares
	// always land on a fresh verified branch in 0 ms without touching live audio sockets.
	var toWarm []ecmpServerKey
	if m.opts.IncludeDiscordVoice && m.opts.DiscordECMPPinning {
		for srv := range activeDiscordSrvs {
			if until, ok := m.fallbackUntil[srv]; ok && now.Before(until) {
				continue
			}
			sb := m.standby[srv]
			if sb == nil || now.Sub(sb.probedAt) >= ecmpStandbyRefreshAge {
				if !m.warming[srv] && now.Sub(m.lastStandbyAttempt[srv]) >= ecmpStandbyRefreshAge {
					m.lastStandbyAttempt[srv] = now
					toWarm = append(toWarm, srv)
				}
			}
		}
	}
	for srv, at := range m.lastStandbyAttempt {
		if !activeSrvs[srv] && now.Sub(at) > 5*time.Minute {
			delete(m.lastStandbyAttempt, srv)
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
	for _, srv := range toWarm {
		m.scheduleStandbyWarm(srv, 0)
	}
}
