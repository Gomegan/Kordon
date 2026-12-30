//go:build windows

package gamefilter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"kordon/internal/winsys"
)

const (
	wdLayerNetwork = 0

	wdParamQueueLength = 0
	wdParamQueueTime   = 1
	wdParamQueueSize   = 2

	wdShutdownRecv = 1
	wdShutdownBoth = 3

	// Bit 19 in WINDIVERT_ADDRESS flags uint32 = Impostor flag
	wdFlagImpostor uint32 = 1 << 19
	// Bit 21 = IPChecksum valid, Bit 23 = UDPChecksum valid
	wdFlagIPChecksum  uint32 = 1 << 21
	wdFlagUDPChecksum uint32 = 1 << 23
)

// wdAddress matches WinDivert 2.2 WINDIVERT_ADDRESS (exact 80 bytes on x86_64 Windows).
type wdAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

type wdAPI struct {
	dll           *windows.LazyDLL
	open          *windows.LazyProc
	recv          *windows.LazyProc
	send          *windows.LazyProc
	shutdown      *windows.LazyProc
	close         *windows.LazyProc
	setParam      *windows.LazyProc
	compileFilter *windows.LazyProc
	calcChecksums *windows.LazyProc
}

func loadWinDivert(dllPath string) (*wdAPI, error) {
	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load WinDivert.dll (%s): %w", dllPath, err)
	}
	return &wdAPI{
		dll:           dll,
		open:          dll.NewProc("WinDivertOpen"),
		recv:          dll.NewProc("WinDivertRecv"),
		send:          dll.NewProc("WinDivertSend"),
		shutdown:      dll.NewProc("WinDivertShutdown"),
		close:         dll.NewProc("WinDivertClose"),
		setParam:      dll.NewProc("WinDivertSetParam"),
		compileFilter: dll.NewProc("WinDivertHelperCompileFilter"),
		calcChecksums: dll.NewProc("WinDivertHelperCalcChecksums"),
	}, nil
}

// CompileFilter validates a WinDivert 2.2 filter expression using WinDivert.dll without requiring Admin rights.
func CompileFilter(dllPath, filter string) error {
	api, err := loadWinDivert(dllPath)
	if err != nil {
		return err
	}
	cstr, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return err
	}
	var errStrPtr uintptr
	var errPos uint32
	r1, _, lastErr := api.compileFilter.Call(
		uintptr(unsafe.Pointer(cstr)),
		uintptr(wdLayerNetwork),
		0,
		0,
		uintptr(unsafe.Pointer(&errStrPtr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	if r1 == 0 {
		return fmt.Errorf("WinDivertHelperCompileFilter failed at pos %d: %v", errPos, lastErr)
	}
	return nil
}

// CalcChecksumsWithDLL invokes WinDivertHelperCalcChecksums (used in unit tests to cross-check our pure-Go checksums).
func CalcChecksumsWithDLL(dllPath string, pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("empty packet")
	}
	api, err := loadWinDivert(dllPath)
	if err != nil {
		return err
	}
	var addr wdAddress
	r1, _, lastErr := api.calcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&addr)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("WinDivertHelperCalcChecksums failed: %v", lastErr)
	}
	return nil
}

func (a *wdAPI) openHandle(filter string, priority int16) (syscall.Handle, error) {
	cstr, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	r1, _, lastErr := a.open.Call(
		uintptr(unsafe.Pointer(cstr)),
		uintptr(wdLayerNetwork),
		uintptr(int64(priority)),
		0,
	)
	h := syscall.Handle(r1)
	if h == syscall.InvalidHandle || h == 0 {
		if errno, ok := lastErr.(syscall.Errno); ok {
			return syscall.InvalidHandle, fmt.Errorf("WinDivertOpen failed (code %d): %w", uint32(errno), errno)
		}
		return syscall.InvalidHandle, fmt.Errorf("WinDivertOpen failed: %v", lastErr)
	}
	// Maximize kernel packet queue so sudden bursts during handshake never drop
	_, _, _ = a.setParam.Call(uintptr(h), wdParamQueueLength, 16384)
	_, _, _ = a.setParam.Call(uintptr(h), wdParamQueueTime, 2000)
	_, _, _ = a.setParam.Call(uintptr(h), wdParamQueueSize, 33554432)
	return h, nil
}

func isRetryableWinDivertOpenErr(err error) (retryable bool, isDisabled bool) {
	if err == nil {
		return false, false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch uint32(errno) {
		case 1058: // ERROR_SERVICE_DISABLED
			return true, true
		case 2, 5, 31, 170, 1056, 1060, 1062, 1072:
			return true, false
		default:
			return false, false
		}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "service cannot be started") || strings.Contains(msg, "disabled") {
		return true, true
	}
	if strings.Contains(msg, "marked for deletion") {
		return true, false
	}
	return false, false
}

func ensureWinDivertServiceDemandStart() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("sc.exe"), "config", "WinDivert", "start=", "demand")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	_ = cmd.Run()
}

func openWinDivertWithRetry(openFn func() (syscall.Handle, error), repairDisabledFn func(), sleepFn func(time.Duration)) (syscall.Handle, error) {
	backoffs := []time.Duration{400 * time.Millisecond, 800 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		h, err := openFn()
		if err == nil {
			return h, nil
		}
		lastErr = err
		retryable, isDisabled := isRetryableWinDivertOpenErr(err)
		if !retryable || attempt == len(backoffs) {
			break
		}
		if isDisabled && repairDisabledFn != nil {
			log.Printf("[gamefilter] служба WinDivert отключена (code 1058) — восстановление типа запуска demand и повтор #%d...", attempt+1)
			repairDisabledFn()
		} else {
			log.Printf("[gamefilter] временный сбой WinDivertOpen (%v) — повтор #%d через %d мс...", err, attempt+1, backoffs[attempt].Milliseconds())
		}
		if sleepFn != nil {
			sleepFn(backoffs[attempt])
		}
	}
	return syscall.InvalidHandle, lastErr
}

func (a *wdAPI) recvPacket(h syscall.Handle, buf []byte, addr *wdAddress) (int, bool) {
	if a == nil || a.recv == nil || len(buf) == 0 || addr == nil {
		return 0, false
	}
	var recvLen uint32
	r1, _, _ := a.recv.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	return int(recvLen), r1 != 0
}

func (a *wdAPI) sendPacket(h syscall.Handle, pkt []byte, addr *wdAddress) bool {
	if a == nil || a.send == nil || len(pkt) == 0 || addr == nil {
		return false
	}
	var sendLen uint32
	r1, _, _ := a.send.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	return r1 != 0
}

func (a *wdAPI) calcPacketChecksums(pkt []byte, addr *wdAddress) bool {
	if len(pkt) == 0 {
		return false
	}
	r1, _, _ := a.calcChecksums.Call(
		uintptr(unsafe.Pointer(&pkt[0])),
		uintptr(len(pkt)),
		uintptr(unsafe.Pointer(addr)),
		0,
	)
	return r1 != 0
}

func (a *wdAPI) shutdownHandle(h syscall.Handle, how uintptr) {
	if a != nil && a.shutdown != nil && h != 0 && h != syscall.InvalidHandle {
		_, _, _ = a.shutdown.Call(uintptr(h), how)
	}
}

func (a *wdAPI) closeHandle(h syscall.Handle) {
	if a != nil && a.close != nil && h != 0 && h != syscall.InvalidHandle {
		_, _, _ = a.close.Call(uintptr(h))
	}
}

type establishedEntry struct {
	flow      FlowTuple
	expiresAt time.Time
}

type flowState struct {
	count     int
	lastSeen  time.Time
	pingFaked bool
	firstLen  uint16
	firstHead [4]byte
	firstHLen uint8
	sawFrag   bool
}

type engineSession struct {
	api          *wdAPI
	handleRW     sync.RWMutex
	handle       syscall.Handle
	ecmp         *ecmpManager
	stopping     atomic.Bool
	loopDone     chan struct{}
	dscpMu       sync.Mutex
	dscpStopCh   chan struct{}
	dscpGen      uint64
	dscpWG       sync.WaitGroup
	teardownOnce sync.Once
	onStopECMP   func() // optional test hook for fault-injection tests
}

func (s *engineSession) cancelDSCPProbe() {
	if s == nil {
		return
	}
	s.dscpMu.Lock()
	if s.dscpStopCh != nil {
		close(s.dscpStopCh)
		s.dscpStopCh = nil
	}
	s.dscpGen++
	s.dscpMu.Unlock()
}

func (s *engineSession) resetDSCPProbe() (chan struct{}, uint64) {
	if s == nil {
		return nil, 0
	}
	s.dscpMu.Lock()
	defer s.dscpMu.Unlock()
	if s.stopping.Load() {
		return nil, 0
	}
	if s.dscpStopCh != nil {
		close(s.dscpStopCh)
	}
	ch := make(chan struct{})
	s.dscpStopCh = ch
	s.dscpGen++
	return ch, s.dscpGen
}

func (s *engineSession) isCurrentDSCPGen(gen uint64) bool {
	if s == nil {
		return false
	}
	s.dscpMu.Lock()
	defer s.dscpMu.Unlock()
	return !s.stopping.Load() && s.dscpGen == gen
}

func (s *engineSession) stopSignalsAndECMP() {
	if s == nil {
		return
	}
	s.teardownOnce.Do(func() {
		s.stopping.Store(true)
		s.cancelDSCPProbe()
		if s.onStopECMP != nil {
			s.onStopECMP()
		}
		if s.ecmp != nil {
			s.ecmp.Stop()
		}
	})
}

// Engine runs Kordon's 5-Tuple Handshake-Only Dynamic GameFilter:
//   - Tracks every unique outgoing UDP (srcPort, dstIP, dstPort) 5-tuple independently.
//   - On packets #1..#4 of any new 5-tuple, injects 6 ACTIVE_GAME_UDP desync fakes STRICTLY BEFORE
//     re-injecting the real packet (matching winws2's proven Fortnite/AWS TSPU punch strength!).
//   - Passes packets #5..#19 straight through with zero fakes.
//   - Once packet #20 arrives on that 5-tuple (~0.3s into a confirmed live match stream — never
//     triggered by 3-packet lobby pings!), performs a Zero-Drop Handle Swap excluding that exact
//     5-tuple right in the Windows kernel (+0.0ms ping, 0% upload loss for the entire match!).
type Engine struct {
	mu            sync.Mutex
	session       *engineSession
	ecmp          *ecmpManager
	lastOpts      Options
	running       bool
	stopping      atomic.Bool
	lastError     string
	established   []establishedEntry
	fakesSent     atomic.Uint64
	handshakes    atomic.Uint64
	ipIDCounter   atomic.Uint32
	dscpWanted    atomic.Bool
	dscpVoice     atomic.Uint32
	dscpGame      atomic.Uint32
	dscpProbePort atomic.Uint32
	dscpProbeVal  atomic.Uint32
	dscpStatus    string
	dscpProbed    bool
	dscpProbing   bool
	excludedIPs   atomic.Pointer[map[string]struct{}]
}

// NewEngine creates an idle Handshake-Only Dynamic GameFilter engine.
func NewEngine() *Engine {
	return &Engine{}
}

// Start opens the WinDivert game UDP filter in default games-only mode.
func (e *Engine) Start(engineDir string) error {
	return e.StartWithOptions(engineDir, Options{IncludeGames: true})
}

// StartWithOptions opens the WinDivert UDP filter for games and/or Discord Voice zero-ping 5-tuple cutoff.
func (e *Engine) StartWithOptions(engineDir string, opts Options) error {
	e.Stop()
	if !opts.IncludeGames && !opts.IncludeDiscordVoice {
		return nil
	}

	dllPath := filepath.Join(engineDir, "bin", "WinDivert.dll")
	api, err := loadWinDivert(dllPath)
	if err != nil {
		e.setError(err.Error())
		return err
	}

	loadBlob := func(name string) []byte {
		data, rerr := os.ReadFile(filepath.Join(engineDir, "bin", name))
		if rerr != nil || len(data) < 64 {
			data = make([]byte, 1200)
			for i := range data {
				data[i] = byte((i*31 + 17) & 0xFF)
			}
		}
		return data
	}
	gameBlob := loadBlob("ACTIVE_GAME_UDP.bin")
	discordBlob := loadBlob("ACTIVE_DISCORD_UDP.bin")
	quicBlob := loadBlob("quic_initial_www_google_com_2.bin")

	initFilter := BuildFilterWithOptions(nil, opts)
	h, err := openWinDivertWithRetry(
		func() (syscall.Handle, error) { return api.openHandle(initFilter, -100) },
		ensureWinDivertServiceDemandStart,
		time.Sleep,
	)
	if err != nil {
		e.setError(err.Error())
		return err
	}

	var ecmpMgr *ecmpManager
	if (opts.IncludeDiscordVoice && opts.DiscordECMPPinning) || (opts.IncludeGames && opts.GameECMPPinning) {
		ecmpMgr = newECMPManager(api, opts)
	}

	sess := &engineSession{
		api:      api,
		handle:   h,
		ecmp:     ecmpMgr,
		loopDone: make(chan struct{}),
	}

	e.mu.Lock()
	e.session = sess
	e.ecmp = ecmpMgr
	e.lastOpts = opts
	e.SetExcludedServerIPs(opts.ExcludedServerIPs)
	e.running = true
	e.stopping.Store(false)
	e.lastError = ""
	e.established = nil
	e.dscpVoice.Store(0)
	e.dscpGame.Store(0)
	e.dscpProbePort.Store(0)
	e.dscpProbeVal.Store(0)
	e.dscpProbed = false
	e.dscpProbing = false
	e.dscpWanted.Store(opts.DSCPQoS)
	if opts.DSCPQoS {
		e.dscpStatus = "probing"
	} else {
		e.dscpStatus = "disabled"
	}
	e.mu.Unlock()

	log.Printf("[gamefilter] 5-Tuple Handshake-Only запущен (games=%v | discord_0ms=%v | ecmp_discord=%v | ecmp_game=%v | dscp_qos=%v | ifIdx=%d | cutoff в ядре после %d пакетов)",
		opts.IncludeGames, opts.IncludeDiscordVoice, ecmpMgr != nil && opts.IncludeDiscordVoice && opts.DiscordECMPPinning, ecmpMgr != nil && opts.IncludeGames && opts.GameECMPPinning, opts.DSCPQoS, opts.BoundIfIndex, CutoffAfterPackets)
	go e.runLoop(sess, h, opts, gameBlob, discordBlob, quicBlob)
	if opts.DSCPQoS {
		e.startDSCPProbeAsync(sess, opts)
	}
	return nil
}

// SetExcludedServerIPs atomically updates the set of public IPv4 VPN server IPs that GameFilter
// must pass straight through with zero fakes, ECMP probing, or DSCP changes (zero handle restart).
func (e *Engine) SetExcludedServerIPs(ips []string) {
	if len(ips) == 0 {
		e.excludedIPs.Store(nil)
		return
	}
	m := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil {
			continue
		}
		m[ip.String()] = struct{}{}
	}
	if len(m) == 0 {
		e.excludedIPs.Store(nil)
		return
	}
	e.excludedIPs.Store(&m)
}

// SetDSCPQoS toggles IPv4 DSCP QoS marking at runtime without restarting WinDivert or ECMP.
func (e *Engine) SetDSCPQoS(enabled bool) {
	e.mu.Lock()
	e.dscpWanted.Store(enabled)
	e.lastOpts.DSCPQoS = enabled
	if !enabled {
		e.dscpVoice.Store(0)
		e.dscpGame.Store(0)
		e.dscpStatus = "disabled"
		e.dscpProbing = false
		sess := e.session
		e.mu.Unlock()
		if sess != nil {
			sess.cancelDSCPProbe()
		}
		return
	}
	sess := e.session
	shouldProbe := e.running && sess != nil && !sess.stopping.Load()
	opts := e.lastOpts
	e.mu.Unlock()
	if shouldProbe {
		e.startDSCPProbeAsync(sess, opts)
	}
}

// Stop shuts down and closes the active WinDivert handle cleanly so WinDivert64.sys can unload.
// Always tears down any active or self-exited session so ECMP handles and DSCP goroutines never leak.
func (e *Engine) Stop() {
	e.mu.Lock()
	sess := e.session
	if sess == nil && !e.running {
		e.mu.Unlock()
		return
	}
	e.stopping.Store(true)
	e.session = nil
	e.running = false
	e.ecmp = nil
	e.established = nil
	e.dscpVoice.Store(0)
	e.dscpGame.Store(0)
	e.dscpProbePort.Store(0)
	e.dscpProbeVal.Store(0)
	e.dscpProbing = false
	e.mu.Unlock()

	if sess == nil {
		return
	}

	// Tear down DSCP probes and ECMP inbound NAT handle first so no goroutines inject on outH.
	sess.stopSignalsAndECMP()

	// Hold sess.handleRW.RLock across WinDivertShutdown so runLoop cannot WinDivertClose mid-call.
	if sess.api != nil {
		sess.handleRW.RLock()
		if sess.handle != 0 && sess.handle != syscall.InvalidHandle {
			sess.api.shutdownHandle(sess.handle, wdShutdownBoth)
		}
		sess.handleRW.RUnlock()
	}
	if sess.loopDone != nil {
		select {
		case <-sess.loopDone:
		case <-time.After(1500 * time.Millisecond):
		}
	}
	sess.dscpWG.Wait()
}

// Stats returns a thread-safe snapshot of active dynamic game flow bypasses.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	recent := make([]string, 0, len(e.established))
	for _, entry := range e.established {
		recent = append(recent, entry.flow.String())
	}
	var ecmpMapped, gameECMPMapped int
	var ecmpBestRTT, gameECMPBestRTT int64
	if e.ecmp != nil {
		ecmpMapped, ecmpBestRTT, gameECMPMapped, gameECMPBestRTT = e.ecmp.Stats()
	}
	return Stats{
		Running:             e.running,
		BypassedServers:     len(e.established),
		RecentServers:       recent,
		FakesSent:           e.fakesSent.Load(),
		HandshakesDone:      e.handshakes.Load(),
		ECMPMappedFlows:     ecmpMapped,
		ECMPBestRTTMs:       ecmpBestRTT,
		GameECMPMappedFlows: gameECMPMapped,
		GameECMPBestRTTMs:   gameECMPBestRTT,
		DSCPStatus:          e.dscpStatus,
		DSCPVoice:           uint8(e.dscpVoice.Load()),
		DSCPGame:            uint8(e.dscpGame.Load()),
		LastError:           e.lastError,
	}
}

// ReprobeECMP triggers a fresh parallel ECMP probe across all active Discord Voice/Stream servers
// (or clears fallback cooldowns when idle) without interrupting an ongoing call.
func (e *Engine) ReprobeECMP() (probedServers int, bestRTTMs int64) {
	e.mu.Lock()
	ecmpMgr := e.ecmp
	e.mu.Unlock()
	if ecmpMgr == nil {
		return 0, 0
	}
	return ecmpMgr.ReprobeActiveServers()
}

func (e *Engine) setError(msg string) {
	e.mu.Lock()
	e.lastError = msg
	e.mu.Unlock()
}

func (e *Engine) nextIPID() uint16 {
	return uint16(0x4200 + e.ipIDCounter.Add(1))
}

func (e *Engine) injectDiscordFakes(api *wdAPI, h syscall.Handle, pkt []byte, addr wdAddress, discordBlob, quicBlob []byte, repeats int) {
	fakeAddr := addr
	fakeAddr.Flags |= wdFlagImpostor | wdFlagIPChecksum | wdFlagUDPChecksum
	for r := 0; r < repeats; r++ {
		if fp, _, _, fok := BuildFakeUDPPacket(pkt, discordBlob, e.nextIPID()); fok && api.sendPacket(h, fp, &fakeAddr) {
			e.fakesSent.Add(1)
		}
		if fp, _, _, fok := BuildFakeUDPPacket(pkt, quicBlob, e.nextIPID()); fok && api.sendPacket(h, fp, &fakeAddr) {
			e.fakesSent.Add(1)
		}
	}
}

func (e *Engine) injectGameFakes(api *wdAPI, h syscall.Handle, pkt []byte, addr wdAddress, gameBlob []byte, repeats int) {
	fakeAddr := addr
	fakeAddr.Flags |= wdFlagImpostor | wdFlagIPChecksum | wdFlagUDPChecksum
	for r := 0; r < repeats; r++ {
		if fp, _, _, fok := BuildFakeUDPPacket(pkt, gameBlob, e.nextIPID()); fok && api.sendPacket(h, fp, &fakeAddr) {
			e.fakesSent.Add(1)
		}
	}
}

func (e *Engine) sendFromAsyncProbe(sess *engineSession, pkt []byte, addr wdAddress, gameBlob, discordBlob, quicBlob []byte, isGame bool, fakeRepeats int) {
	if sess == nil || sess.stopping.Load() || sess.api == nil {
		return
	}
	sess.handleRW.RLock()
	h := sess.handle
	if h != 0 && h != syscall.InvalidHandle {
		if fakeRepeats > 0 {
			if isGame {
				e.injectGameFakes(sess.api, h, pkt, addr, gameBlob, fakeRepeats)
			} else {
				e.injectDiscordFakes(sess.api, h, pkt, addr, discordBlob, quicBlob, fakeRepeats)
			}
		}
		sess.api.sendPacket(h, pkt, &addr)
	}
	sess.handleRW.RUnlock()
}

func (e *Engine) runLoop(sess *engineSession, curH syscall.Handle, opts Options, gameBlob, discordBlob, quicBlob []byte) {
	api := sess.api
	ecmpMgr := sess.ecmp
	defer func() {
		// Always tear down DSCP probe signal & ECMP inbound handle even on abnormal recv-error exit.
		sess.stopSignalsAndECMP()
		sess.handleRW.Lock()
		if api != nil {
			api.closeHandle(curH)
		}
		sess.handle = syscall.InvalidHandle
		sess.handleRW.Unlock()
		e.mu.Lock()
		if e.session == sess {
			e.running = false
			e.ecmp = nil
			e.dscpVoice.Store(0)
			e.dscpGame.Store(0)
		}
		e.mu.Unlock()
		close(sess.loopDone)
	}()

	buf := make([]byte, 65536)
	drainBuf := make([]byte, 65536)
	flows := make(map[FlowTuple]*flowState)
	probeLastFake := make(map[uint16]time.Time)
	loggedDiscordDst := make(map[string]time.Time)
	ownerRes := newPortOwnerResolver()
	var curPrio int16 = -100
	engineStartedAt := time.Now()
	lastPrune := time.Now()
	var swapBackoffUntil time.Time
	var lastSwapWarnAt time.Time
	consecutiveRecvErrs := 0

	asyncSender := func(pkt []byte, addr wdAddress, isGame bool, fakeRepeats int) {
		e.sendFromAsyncProbe(sess, pkt, addr, gameBlob, discordBlob, quicBlob, isGame, fakeRepeats)
	}

	for !sess.stopping.Load() {
		var addr wdAddress
		n, ok := api.recvPacket(curH, buf, &addr)
		if !ok || n <= 0 {
			if sess.stopping.Load() {
				return
			}
			consecutiveRecvErrs++
			time.Sleep(5 * time.Millisecond)
			if consecutiveRecvErrs >= 200 {
				log.Printf("[gamefilter] WinDivertRecv завершился серией ошибок (%d подряд) — остановка цикла фильтра", consecutiveRecvErrs)
				return
			}
			continue
		}
		consecutiveRecvErrs = 0

		origPkt := buf[:n]
		pkt := origPkt
		wasNormalizedFrag := false
		_, dstIP, srcPort, dstPort, _, valid := ParseIPv4UDP(pkt)
		if !valid {
			if norm, ok := NormalizeFragmentedRakNetOCR1(origPkt, e.nextIPID()); ok {
				if _, dIP, sP, dP, _, nValid := ParseIPv4UDP(norm); nValid {
					pkt = norm
					dstIP, srcPort, dstPort = dIP, sP, dP
					valid = true
					wasNormalizedFrag = true
				}
			}
			if !valid {
				api.sendPacket(curH, origPkt, &addr)
				continue
			}
		}

		// 0. Kordon's single-socket interleaved DSCP QoS self-check probes (0/CS4/EF).
		if pp := e.dscpProbePort.Load(); pp != 0 && uint32(srcPort) == pp {
			if dscpVal := uint8(e.dscpProbeVal.Load()); dscpVal > 0 {
				SetIPv4DSCP(pkt, dscpVal)
				api.calcPacketChecksums(pkt, &addr)
			}
			api.sendPacket(curH, pkt, &addr)
			continue
		}

		// 1. Kordon's own ECMP Smart-Port probes: inject TSPU fakes on packet #1
		// (using a 2s window per port so Probe #2 measures pure wire RTT with zero fakes).
		// Exempt RakNet 0x05 OCR1 fallback packets so they still get TSPU fakes after a 0x01 miss.
		if ecmpMgr != nil {
			if pKind := ecmpMgr.ProbePortKind(srcPort); pKind != probeKindNone {
				isRakNetOCR1 := false
				if pKind == probeKindGame {
					ihl := int(pkt[0]&0x0F) * 4
					if ihl >= 20 && len(pkt) >= ihl+8+18 && pkt[ihl+8] == 0x05 && bytes.Equal(pkt[ihl+9:ihl+25], rakNetMagic) {
						isRakNetOCR1 = true
					}
				}
				nowProbe := time.Now()
				if isRakNetOCR1 || nowProbe.Sub(probeLastFake[srcPort]) > 2*time.Second {
					probeLastFake[srcPort] = nowProbe
					if pKind == probeKindGame {
						e.injectGameFakes(api, curH, pkt, addr, gameBlob, FakesPerHandshakePacket)
					} else {
						e.injectDiscordFakes(api, curH, pkt, addr, discordBlob, quicBlob, 2)
					}
				}
				api.sendPacket(curH, pkt, &addr)
				continue
			}
		}

		dstIPStr := dstIP.String()
		if excl := e.excludedIPs.Load(); excl != nil {
			if _, skip := (*excl)[dstIPStr]; skip {
				api.sendPacket(curH, origPkt, &addr)
				continue
			}
		}
		key := FlowTuple{SrcPort: srcPort, DstIP: dstIPStr, DstPort: dstPort}

		// 2. Lock-free hot path for already-pinned Discord ECMP Smart-Port flows!
		if ecmpMgr != nil {
			if entry := ecmpMgr.LookupOutbound(key); entry != nil {
				repunchAttempt, silentSec, shouldRepunch := entry.noteOutbound(time.Now().UnixNano())
				var rotatedOldPort uint16
				didRotate := false
				if shouldRepunch {
					if repunchAttempt == 1 {
						entry.dscpDisabled.Store(true)
						ecmpMgr.InvalidateAndWarmStandby(ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort})
					} else if rotated, oldPort, ok := ecmpMgr.RotateFlowToStandby(entry.flow); ok {
						entry = rotated
						rotatedOldPort = oldPort
						didRotate = true
					} else {
						ecmpMgr.InvalidateAndWarmStandby(ecmpServerKey{DstIP: entry.flow.DstIP, DstPort: entry.flow.DstPort})
					}
				}
				RewriteUDPSrcPort(pkt, entry.mappedPort)
				if e.dscpWanted.Load() && !entry.dscpDisabled.Load() {
					var dscp uint8
					if entry.isGame {
						dscp = uint8(e.dscpGame.Load())
					} else {
						dscp = uint8(e.dscpVoice.Load())
					}
					if dscp > 0 {
						SetIPv4DSCP(pkt, dscp)
					}
				}
				api.calcPacketChecksums(pkt, &addr)
				if shouldRepunch {
					e.injectDiscordFakes(api, curH, pkt, addr, discordBlob, quicBlob, 3)
					if repunchAttempt == 1 {
						log.Printf("[gamefilter] Discord Voice/Stream %s:%d (порт :%d): входящие UDP пропали на %dс при активном выходе — сброс DSCP в 0, перепрогрев standby и повторный пробой ТСПУ (#%d/%d)",
							entry.flow.DstIP, entry.flow.DstPort, entry.mappedPort, silentSec, repunchAttempt, discordRepunchMaxAttempts+1)
					} else if didRotate {
						log.Printf("[gamefilter] Discord Voice/Stream %s:%d: порт :%d не ответил за %dс — аварийное переключение на свежий порт :%d (%d мс, DSCP=0, #%d/%d)",
							entry.flow.DstIP, entry.flow.DstPort, rotatedOldPort, silentSec, entry.mappedPort, entry.probeRTTMs, repunchAttempt, discordRepunchMaxAttempts+1)
					} else {
						log.Printf("[gamefilter] Discord Voice/Stream %s:%d (порт :%d): входящие UDP пропали на %dс при активном выходе — повторный пробой ТСПУ (#%d/%d)",
							entry.flow.DstIP, entry.flow.DstPort, entry.mappedPort, silentSec, repunchAttempt, discordRepunchMaxAttempts+1)
					}
				}
				api.sendPacket(curH, pkt, &addr)
				continue
			}
			if ecmpMgr.BufferIfPending(key, pkt, addr) {
				continue
			}
		}

		// Never touch forwarded copies of Kordon's own "KOR\0" Discord IP Discovery probe packets
		// (prevents recursive ECMP Smart-Port amplification when a TUN VPN is active).
		if IsOwnDiscordProbePacket(pkt) {
			api.sendPacket(curH, origPkt, &addr)
			continue
		}

		ownerExe := ownerRes.OwnerExe(srcPort)
		if ownerExe == "" && opts.IncludeDiscordVoice && IsDiscordVoicePort(dstPort) && IsDiscordDiscoveryPacket(pkt) {
			// Bypass the 2ms miss cooldown strictly on rare 74-byte IP Discovery packets
			// so a sibling discord_media.exe socket opened <2ms later still enters ECMP Smart-Port.
			ownerExe = ownerRes.OwnerExeFresh(srcPort)
		}
		isDiscord := ClassifyDiscordUDPFlow(ownerExe, dstPort, opts.IncludeDiscordVoice && (ownerExe != "" || !ownerRes.HasData()))
		if isDiscord && !opts.IncludeDiscordVoice {
			api.sendPacket(curH, origPkt, &addr)
			continue
		}

		// 3. Brand-new Discord Voice/Stream socket starting with 74-byte IP Discovery ("echo"):
		// pin to a pre-warmed (0 ms) or freshly probed (~110 ms) clean ECMP local port!
		// Mid-call RTP streams (already connected before Kordon started) are intentionally NOT
		// remapped so existing calls experience zero audio interruption.
		if ecmpMgr != nil && opts.IncludeDiscordVoice && opts.DiscordECMPPinning && ecmpMgr.Available() &&
			(IsDiscordProcess(ownerExe) || (ownerExe == "" && !ownerRes.HasData())) &&
			IsDiscordVoicePort(dstPort) && IsDiscordDiscoveryPacket(pkt) && !ecmpMgr.IsServerFallback(dstIPStr, dstPort) {
			if entry, ok := ecmpMgr.TryAssignStandby(key, ownerExe); ok {
				RewriteUDPSrcPort(pkt, entry.mappedPort)
				api.calcPacketChecksums(pkt, &addr)
				e.injectDiscordFakes(api, curH, pkt, addr, discordBlob, quicBlob, 3)
				api.sendPacket(curH, pkt, &addr)
				e.handshakes.Add(1)
				continue
			}
			if ecmpMgr.StartProbeAndBind(key, ownerExe, pkt, addr, asyncSender) {
				e.handshakes.Add(1)
				continue
			}
		}

		// PID-Aware Non-Game Exclusion: never inject fakes or burn WinDivert slots
		// on browsers, torrent clients, video calls, VPNs, or Windows system services!
		// Discord is tracked separately so its long-lived streams also get 0ms kernel cutoff!
		if !isDiscord && (!opts.IncludeGames || IsExcludedNonGameProcess(ownerExe)) {
			api.sendPacket(curH, origPkt, &addr)
			continue
		}

		// 4. Tier-1 stateless game handshakes (RakNet/Roblox, Unreal/Fortnite, DTLS-HVR):
		// race Packet #1 across 8 clean local ports in 43000..43127 BEFORE a server session exists!
		// In-match Fortnite/Unreal UDPQoS (:22222) timestamped ping packets are NEVER buffered:
		// Packet #1 passes immediately (0 ms) while a cached clean port warms once in background.
		// Skips the first 3s after GameFilter startup so mid-match sockets live before restart are untouched.
		now := time.Now()
		if !isDiscord && opts.IncludeGames && opts.GameECMPPinning && ecmpMgr != nil && ecmpMgr.Available() &&
			now.Sub(engineStartedAt) > 3*time.Second && !ecmpMgr.IsServerFallback(dstIPStr, dstPort) {
			if flows[key] == nil {
				if proto, payload := DetectGameStatelessHandshake(pkt, ownerExe); proto != ProtoNone {
					if wasNormalizedFrag {
						api.calcPacketChecksums(pkt, &addr)
					}
					if ecmpMgr.StartGameProbeAndBind(key, ownerExe, proto, payload, pkt, addr, asyncSender) {
						e.handshakes.Add(1)
						continue
					}
				} else if proto, rnaPayload := DetectRobloxRnaHandshake(pkt, ownerExe); proto != ProtoNone {
					if ecmpMgr.StartFirstReplyRaceAndBind(key, ownerExe, proto, rnaPayload, pkt, addr, asyncSender) {
						e.handshakes.Add(1)
						continue
					}
				} else if ecmpMgr.HasActiveGameServer(dstIPStr) {
					if _, qosPayload := DetectActiveMatchQoSHandshake(pkt, ownerExe); len(qosPayload) > 0 {
						if entry, ok := ecmpMgr.TryAssignOrWarmGameQoS(key, ownerExe, qosPayload); ok {
							RewriteUDPSrcPort(pkt, entry.mappedPort)
							api.calcPacketChecksums(pkt, &addr)
							api.sendPacket(curH, pkt, &addr)
							continue
						}
					}
				}
			} else if proto, payload := DetectGameStatelessHandshake(pkt, ownerExe); proto == ProtoRakNet {
				if wasNormalizedFrag {
					api.calcPacketChecksums(pkt, &addr)
				}
				// Minecraft Bedrock may send 0x01/0x02 UnconnectedPing packets on the same socket before OCR1 (0x05).
				if ecmpMgr.StartGameProbeAndBind(key, ownerExe, proto, payload, pkt, addr, asyncSender) {
					e.handshakes.Add(1)
					continue
				}
			}
		}

		st := flows[key]
		if st == nil || now.Sub(st.lastSeen) > 30*time.Second {
			if st == nil && len(flows) >= 4096 {
				var oldestK FlowTuple
				var oldestT time.Time
				first := true
				for fk, fv := range flows {
					if first || fv.lastSeen.Before(oldestT) {
						oldestK = fk
						oldestT = fv.lastSeen
						first = false
					}
				}
				if !first {
					delete(flows, oldestK)
				}
			}
			st = &flowState{}
			flows[key] = st
		}
		st.lastSeen = now
		if !isDiscord && opts.IncludeGames && IsRakNetUnconnectedPing(pkt) {
			if !st.pingFaked {
				st.pingFaked = true
				e.injectGameFakes(api, curH, pkt, addr, gameBlob, QoSFakesPerHandshakePacket)
			}
			api.sendPacket(curH, pkt, &addr)
			continue
		}
		st.count++
		if st.count == 1 {
			ihl := int(pkt[0]&0x0F) * 4
			end := len(pkt)
			if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
				end = ipTotal
			}
			if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
				end = ihl + udpLen
			}
			p := pkt[ihl+8 : end]
			if len(p) > 0xFFFF {
				st.firstLen = 0xFFFF
			} else {
				st.firstLen = uint16(len(p))
			}
			st.firstHLen = uint8(min(4, len(p)))
			copy(st.firstHead[:], p[:st.firstHLen])
		}
		if wasNormalizedFrag {
			st.sawFrag = true
		}

		if isDiscord && opts.IncludeDiscordVoice {
			if st.count <= HandshakePacketsPerFlow {
				e.injectDiscordFakes(api, curH, pkt, addr, discordBlob, quicBlob, 4)
			}
		} else if !isDiscord && opts.IncludeGames {
			if fakeRepeats := GameHandshakeFakeCount(dstPort, st.count); fakeRepeats > 0 {
				// Inject ACTIVE_GAME_UDP fakes STRICTLY BEFORE re-injecting the real game packet!
				fakeAddr := addr
				fakeAddr.Flags |= wdFlagImpostor | wdFlagIPChecksum | wdFlagUDPChecksum
				for r := 0; r < fakeRepeats; r++ {
					if fakePkt, _, _, fok := BuildFakeUDPPacket(pkt, gameBlob, e.nextIPID()); fok {
						if api.sendPacket(curH, fakePkt, &fakeAddr) {
							e.fakesSent.Add(1)
						}
					}
				}
			}
		}

		if wasNormalizedFrag {
			api.calcPacketChecksums(pkt, &addr)
		}
		// Always re-inject the real packet immediately!
		api.sendPacket(curH, pkt, &addr)

		handshakeDoneAt := HandshakePacketsPerFlow
		if !isDiscord {
			handshakeDoneAt = GameHandshakePackets(dstPort)
		}
		if st.count == handshakeDoneAt && (!isDiscord || opts.IncludeDiscordVoice) {
			e.handshakes.Add(1)
		}

		// Once a 5-tuple hits CutoffAfterPackets (confirmed active match or Discord voice/stream!),
		// perform Zero-Drop Handle Swap excluding ONLY this exact 5-tuple in the Windows kernel!
		// If Windows WFP is temporarily locked (e.g. FWP_E_IN_USE during active kernel anti-cheat),
		// back off cleanly for 60s without log spam while keeping established flows fake-free.
		if st.count >= CutoffAfterPackets && !now.Before(swapBackoffUntil) {
			newExcluded := e.previewEstablished(key)
			nextPrio := int16(-101)
			if curPrio == -101 {
				nextPrio = -100
			}
			newFilter := BuildFilterWithOptions(newExcluded, opts)
			newH, err := api.openHandle(newFilter, nextPrio)
			if err != nil {
				swapBackoffUntil = now.Add(60 * time.Second)
				if now.Sub(lastSwapWarnAt) >= 5*time.Minute {
					lastSwapWarnAt = now
					log.Printf("[gamefilter] WFP временно занят (%v) — потоки работают в мягком режиме без фейков (повтор через 60с)", err)
				}
			} else {
				newExcluded = e.recordEstablished(key)
				api.shutdownHandle(curH, wdShutdownRecv)
				for {
					var dAddr wdAddress
					dn, dok := api.recvPacket(curH, drainBuf, &dAddr)
					if !dok || dn <= 0 {
						break
					}
					dpkt := drainBuf[:dn]
					_, dDstIP, dSrcP, dDstP, _, dValid := ParseIPv4UDP(dpkt)
					if !dValid && ecmpMgr != nil {
						if norm, ok := NormalizeFragmentedRakNetOCR1(dpkt, e.nextIPID()); ok {
							if _, nDstIP, nSrcP, nDstP, _, nValid := ParseIPv4UDP(norm); nValid {
								nDstIPStr := nDstIP.String()
								skipExcl := false
								if excl := e.excludedIPs.Load(); excl != nil {
									_, skipExcl = (*excl)[nDstIPStr]
								}
								if !skipExcl {
									nKey := FlowTuple{SrcPort: nSrcP, DstIP: nDstIPStr, DstPort: nDstP}
									if entry := ecmpMgr.LookupOutbound(nKey); entry != nil {
										dpkt = norm
										dDstIP, dSrcP, dDstP = nDstIP, nSrcP, nDstP
										dValid = true
									} else if ecmpMgr.BufferIfPending(nKey, norm, dAddr) {
										continue
									}
								}
							}
						}
					}
					if dValid {
						if pp := e.dscpProbePort.Load(); pp != 0 && uint32(dSrcP) == pp {
							if dscpVal := uint8(e.dscpProbeVal.Load()); dscpVal > 0 {
								SetIPv4DSCP(dpkt, dscpVal)
								api.calcPacketChecksums(dpkt, &dAddr)
							}
							api.sendPacket(newH, dpkt, &dAddr)
							continue
						}
						if ecmpMgr != nil && ecmpMgr.ProbePortKind(dSrcP) != probeKindNone {
							api.sendPacket(newH, dpkt, &dAddr)
							continue
						}
						dDstIPStr := dDstIP.String()
						if excl := e.excludedIPs.Load(); excl != nil {
							if _, skip := (*excl)[dDstIPStr]; skip {
								api.sendPacket(newH, dpkt, &dAddr)
								continue
							}
						}
						dKey := FlowTuple{SrcPort: dSrcP, DstIP: dDstIPStr, DstPort: dDstP}
						if ecmpMgr != nil {
							if entry := ecmpMgr.LookupOutbound(dKey); entry != nil {
								RewriteUDPSrcPort(dpkt, entry.mappedPort)
								if e.dscpWanted.Load() && !entry.dscpDisabled.Load() {
									var dscp uint8
									if entry.isGame {
										dscp = uint8(e.dscpGame.Load())
									} else {
										dscp = uint8(e.dscpVoice.Load())
									}
									if dscp > 0 {
										SetIPv4DSCP(dpkt, dscp)
									}
								}
								api.calcPacketChecksums(dpkt, &dAddr)
							} else if ecmpMgr.BufferIfPending(dKey, dpkt, dAddr) {
								continue
							}
						}
					}
					api.sendPacket(newH, dpkt, &dAddr)
				}
				sess.handleRW.Lock()
				if sess.stopping.Load() {
					api.closeHandle(newH)
					sess.handleRW.Unlock()
					return
				}
				api.closeHandle(curH)
				curH = newH
				curPrio = nextPrio
				sess.handle = curH
				sess.handleRW.Unlock()

				firstLen := st.firstLen
				firstHead := st.firstHead[:st.firstHLen]
				sawFrag := st.sawFrag
				delete(flows, key)
				procTag := ""
				if ownerExe != "" {
					procTag = "[" + ownerExe + "] "
				}
				shouldLog := true
				if isDiscord {
					dstKey := fmt.Sprintf("%s:%d", key.DstIP, key.DstPort)
					if lastAt, ok := loggedDiscordDst[dstKey]; ok && now.Sub(lastAt) < 30*time.Minute {
						shouldLog = false
					} else {
						loggedDiscordDst[dstKey] = now
					}
				}
				if shouldLog {
					kind := "матч-поток"
					diag := ""
					if isDiscord {
						kind = "голос/стрим"
					} else if sawFrag {
						diag = fmt.Sprintf(" | p1=%dB [%x],frag", firstLen, firstHead)
					} else {
						diag = fmt.Sprintf(" | p1=%dB [%x]", firstLen, firstHead)
					}
					log.Printf("[gamefilter] %s %s%s подтверждён (%d пак.) и выведен из WinDivert — далее 0 мс / 0%% потерь (активно потоков: %d%s)",
						kind, procTag, key, CutoffAfterPackets, len(newExcluded), diag)
				}
			}
		}

		// Periodically prune stale short-lived flows and probe counters so memory stays tiny
		if now.Sub(lastPrune) > 60*time.Second {
			lastPrune = now
			for k, v := range flows {
				if now.Sub(v.lastSeen) > 45*time.Second {
					delete(flows, k)
				}
			}
			for dk, dt := range loggedDiscordDst {
				if now.Sub(dt) > 35*time.Minute {
					delete(loggedDiscordDst, dk)
				}
			}
			if len(probeLastFake) > 64 {
				clear(probeLastFake)
			}
		}
	}
}

func (e *Engine) previewEstablished(flow FlowTuple) []FlowTuple {
	now := time.Now()
	livePorts := queryUDPv4PortOwners()

	e.mu.Lock()
	defer e.mu.Unlock()

	kept := make([]FlowTuple, 0, len(e.established)+1)
	for _, item := range e.established {
		if item.flow == flow || !now.Before(item.expiresAt) {
			continue
		}
		if len(livePorts) > 0 {
			if _, stillOpen := livePorts[item.flow.SrcPort]; !stillOpen {
				continue
			}
		}
		kept = append(kept, item.flow)
	}
	kept = append(kept, flow)
	if len(kept) > MaxDynamicExcludedFlows {
		kept = kept[len(kept)-MaxDynamicExcludedFlows:]
	}
	return kept
}

func (e *Engine) recordEstablished(flow FlowTuple) []FlowTuple {
	now := time.Now()
	const ttl = 40 * time.Minute
	livePorts := queryUDPv4PortOwners()

	e.mu.Lock()
	defer e.mu.Unlock()

	kept := make([]establishedEntry, 0, len(e.established)+1)
	for _, item := range e.established {
		if item.flow == flow || !now.Before(item.expiresAt) {
			continue
		}
		// Automatically reap closed UDP sockets (finished matches!) so active matches NEVER get evicted!
		if len(livePorts) > 0 {
			if _, stillOpen := livePorts[item.flow.SrcPort]; !stillOpen {
				continue
			}
		}
		kept = append(kept, item)
	}
	kept = append(kept, establishedEntry{flow: flow, expiresAt: now.Add(ttl)})
	if len(kept) > MaxDynamicExcludedFlows {
		kept = kept[len(kept)-MaxDynamicExcludedFlows:]
	}
	e.established = kept

	out := make([]FlowTuple, len(kept))
	for i, item := range kept {
		out[i] = item.flow
	}
	return out
}
