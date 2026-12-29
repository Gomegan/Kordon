package l3engine

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"kordon/internal/coexist"
	"kordon/internal/gamefilter"
)

// limitedTailBuffer safely retains only the last maxBytes of winws2 stdout/stderr
// so long-running sessions never leak RAM while still capturing startup errors.
type limitedTailBuffer struct {
	mu       sync.Mutex
	maxBytes int
	buf      []byte
}

func (b *limitedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.maxBytes {
		b.buf = append(b.buf[:0], p[len(p)-b.maxBytes:]...)
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.maxBytes {
		b.buf = append(b.buf[:0], b.buf[len(b.buf)-b.maxBytes:]...)
	}
	return len(p), nil
}

func (b *limitedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Manager controls the lifecycle of the winws2.exe L3/L4 packet engine AND Kordon's
// dedicated Handshake-Only Dynamic GameFilter (0 ms in-match overhead) cleanly in lockstep.
type Manager struct {
	EngineDir   string
	ProfilePath string

	mu           sync.Mutex
	cmd          *exec.Cmd
	cmdDone      chan struct{}
	probeStop    func()
	probeSeq     uint64
	gameFilter   *gamefilter.Engine
	activeGFOpts gamefilter.Options
	coex         CoexistOptions
	running      bool
	profile    Profile
	startedAt  time.Time
	lastError  string
	pausedAC   bool   // paused automatically by Anti-Cheat Guard
	pausedBy   string // name of anti-cheat process that triggered pause
}

// StatusSnapshot describes the live state of the L3 engine and dynamic GameFilter for Web UI / API.
type StatusSnapshot struct {
	Running         bool             `json:"running"`
	PID             int              `json:"pid"`
	StartedAt       time.Time        `json:"started_at,omitempty"`
	Profile         Profile          `json:"profile"`
	LastError       string           `json:"last_error,omitempty"`
	PausedAntiCheat bool             `json:"paused_anticheat"`
	PausedBy        string           `json:"paused_by,omitempty"`
	GameFilter      gamefilter.Stats `json:"game_filter"`
}

// NewManager initializes a Manager for the given engine directory and profile JSON file.
func NewManager(engineDir, profilePath string) *Manager {
	p, promotedTo, migrated := loadProfileWithMigration(profilePath)
	if migrated && profilePath != "" {
		log.Printf("[l3engine] авто-миграция Discord: fake_badsum_disorder -> %s (из проверенного резерва, 0 сек простоя)", promotedTo)
		_ = SaveProfile(profilePath, p)
	}
	return &Manager{
		EngineDir:   engineDir,
		ProfilePath: profilePath,
		profile:     p,
		gameFilter:  gamefilter.NewEngine(),
	}
}

// Profile returns a deep copy of the active profile.
func (m *Manager) Profile() Profile {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.profile.Clone()
}

// CoexistOptions returns a copy of the active physical-NIC isolation and VPN server exclusion settings.
func (m *Manager) CoexistOptions() CoexistOptions {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := CoexistOptions{BoundIfIndex: m.coex.BoundIfIndex}
	if len(m.coex.ExcludedServerIPs) > 0 {
		out.ExcludedServerIPs = append([]string(nil), m.coex.ExcludedServerIPs...)
	}
	return out
}

func normalizeCoexistOptions(in CoexistOptions) CoexistOptions {
	out := CoexistOptions{BoundIfIndex: in.BoundIfIndex}
	if len(in.ExcludedServerIPs) == 0 {
		return out
	}
	seen := make(map[string]struct{}, len(in.ExcludedServerIPs))
	ips := make([]string, 0, len(in.ExcludedServerIPs))
	for _, raw := range in.ExcludedServerIPs {
		ip, ok := coexist.IsValidPublicUnicastIP(raw)
		if !ok {
			continue
		}
		norm := ip.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		ips = append(ips, norm)
	}
	slices.Sort(ips)
	out.ExcludedServerIPs = ips
	return out
}

// SetCoexistence updates physical-NIC ifIdx isolation and excluded VPN server IPs.
// When only ExcludedServerIPs changes while running, GameFilter is updated lock-free with
// zero interruption to Discord Voice or active game matches (only winws2 reloads ipset-exclude-coex.txt).
func (m *Manager) SetCoexistence(next CoexistOptions) error {
	next = normalizeCoexistOptions(next)
	m.mu.Lock()
	defer m.mu.Unlock()

	ifIdxChanged := m.coex.BoundIfIndex != next.BoundIfIndex
	ipsChanged := !slices.Equal(m.coex.ExcludedServerIPs, next.ExcludedServerIPs)

	if err := EnsureCoexistIPSet(m.EngineDir, next.ExcludedServerIPs); err != nil {
		return err
	}
	m.coex = next
	if m.gameFilter != nil {
		m.gameFilter.SetExcludedServerIPs(next.ExcludedServerIPs)
	}
	if !m.running || (!ifIdxChanged && !ipsChanged) {
		return nil
	}
	return m.startLocked(m.profile, ifIdxChanged)
}

func gameFilterOptionsForProfile(p Profile) gamefilter.Options {
	return gameFilterOptionsForProfileWithCoexist(p, CoexistOptions{})
}

func gameFilterOptionsForProfileWithCoexist(p Profile, coex CoexistOptions) gamefilter.Options {
	return gamefilter.Options{
		IncludeGames:        p.GameFilterMode == "handshake",
		IncludeDiscordVoice: p.DiscordVoiceMode == "zero_ping",
		DiscordECMPPinning:  p.DiscordVoiceMode == "zero_ping" && !p.DiscordECMPDisabled,
		GameECMPPinning:     p.GameFilterMode == "handshake" && !p.GameECMPDisabled,
		DSCPQoS:             !p.DSCPQoSDisabled,
		BoundIfIndex:        coex.BoundIfIndex,
		ExcludedServerIPs:   append([]string(nil), coex.ExcludedServerIPs...),
	}
}

func fallbackMapsEqual(a, b map[ServiceClass][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || !slices.Equal(va, vb) {
			return false
		}
	}
	return true
}

func stringMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func winwsProfileChanged(prev, next Profile) bool {
	return prev.YouTubeStrategy != next.YouTubeStrategy ||
		prev.DiscordStrategy != next.DiscordStrategy ||
		prev.CloudflareStrategy != next.CloudflareStrategy ||
		prev.GamesStrategy != next.GamesStrategy ||
		prev.GeneralStrategy != next.GeneralStrategy ||
		prev.YouTubeWSMode != next.YouTubeWSMode ||
		prev.YouTubeQUICDrop != next.YouTubeQUICDrop ||
		prev.DiscordVoiceMode != next.DiscordVoiceMode ||
		prev.GameFilterMode != next.GameFilterMode ||
		prev.CoverageMode != next.CoverageMode ||
		prev.AIUnlockEnabled != next.AIUnlockEnabled ||
		prev.TwitchUnlockEnabled != next.TwitchUnlockEnabled ||
		prev.SpotifyUnlockDisabled != next.SpotifyUnlockDisabled ||
		prev.DisableAntiDropECH != next.DisableAntiDropECH ||
		!fallbackMapsEqual(prev.FallbackStrategies, next.FallbackStrategies) ||
		!stringMapsEqual(prev.PinnedStrategies, next.PinnedStrategies) ||
		!slices.Equal(prev.CustomDomains, next.CustomDomains) ||
		!slices.Equal(prev.ExcludeDomains, next.ExcludeDomains) ||
		!slices.Equal(prev.ExcludeApps, next.ExcludeApps) ||
		!slices.Equal(prev.QUICDropDomains, next.QUICDropDomains)
}

func gameFilterSyncNeeded(activeOpts gamefilter.Options, gfRunning bool, next Profile) bool {
	return gameFilterSyncNeededWithCoexist(activeOpts, gfRunning, next, CoexistOptions{
		BoundIfIndex: activeOpts.BoundIfIndex,
	})
}

func gameFilterSyncNeededWithCoexist(activeOpts gamefilter.Options, gfRunning bool, next Profile, coex CoexistOptions) bool {
	nextOpts := gameFilterOptionsForProfileWithCoexist(next, coex)
	wantRun := nextOpts.IncludeGames || nextOpts.IncludeDiscordVoice
	// DSCPQoS and ExcludedServerIPs update seamlessly at runtime without restarting WinDivert/ECMP.
	return activeOpts.IncludeGames != nextOpts.IncludeGames ||
		activeOpts.IncludeDiscordVoice != nextOpts.IncludeDiscordVoice ||
		activeOpts.DiscordECMPPinning != nextOpts.DiscordECMPPinning ||
		activeOpts.GameECMPPinning != nextOpts.GameECMPPinning ||
		activeOpts.BoundIfIndex != nextOpts.BoundIfIndex ||
		wantRun != gfRunning
}

func (m *Manager) syncGameFilterLocked(p Profile, coex CoexistOptions) {
	if m.gameFilter == nil {
		return
	}
	opts := gameFilterOptionsForProfileWithCoexist(p, coex)
	if opts.IncludeGames || opts.IncludeDiscordVoice {
		if gerr := m.gameFilter.StartWithOptions(m.EngineDir, opts); gerr != nil {
			log.Printf("[gamefilter] предупреждение при запуске Handshake-Only фильтра: %v", gerr)
			return
		}
		m.activeGFOpts = opts
		return
	}
	m.gameFilter.Stop()
	m.activeGFOpts = gamefilter.Options{}
}

// UpdateProfile persists a new profile and restarts only the subsystems whose settings changed
// (so adding Telegram proxies/excluded domains or changing TCP strategies never drops Discord voice/games!).
func (m *Manager) UpdateProfile(p Profile) error {
	p = p.Clone()
	if err := SaveProfile(m.ProfilePath, p); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	prev := m.profile
	m.profile = p.Clone()
	if !m.running {
		return nil
	}

	needWinws := winwsProfileChanged(prev, p)
	gfRunning := m.gameFilter != nil && m.gameFilter.Stats().Running
	needGF := gameFilterSyncNeededWithCoexist(m.activeGFOpts, gfRunning, p, m.coex)

	if !needWinws && !needGF {
		if gfRunning && m.gameFilter != nil {
			if nextOpts := gameFilterOptionsForProfileWithCoexist(p, m.coex); m.activeGFOpts.DSCPQoS != nextOpts.DSCPQoS {
				m.gameFilter.SetDSCPQoS(nextOpts.DSCPQoS)
				m.activeGFOpts.DSCPQoS = nextOpts.DSCPQoS
			}
		}
		return nil
	}
	if needWinws {
		if !needGF && gfRunning && m.gameFilter != nil {
			if nextOpts := gameFilterOptionsForProfileWithCoexist(p, m.coex); m.activeGFOpts.DSCPQoS != nextOpts.DSCPQoS {
				m.gameFilter.SetDSCPQoS(nextOpts.DSCPQoS)
				m.activeGFOpts.DSCPQoS = nextOpts.DSCPQoS
			}
		}
		return m.startLocked(p, needGF)
	}
	m.syncGameFilterLocked(p, m.coex)
	return nil
}

// ApplyProfileAndEnsureRunning persists p, ensures winws2 is running with p, and only restarts
// Kordon's dynamic GameFilter/ECMP engine when UDP/ECMP options changed or GameFilter is stopped.
func (m *Manager) ApplyProfileAndEnsureRunning(p Profile) error {
	p = p.Clone()
	if err := SaveProfile(m.ProfilePath, p); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.profile = p.Clone()
	gfRunning := m.gameFilter != nil && m.gameFilter.Stats().Running
	needGF := gameFilterSyncNeededWithCoexist(m.activeGFOpts, gfRunning, p, m.coex)
	if !needGF && gfRunning && m.gameFilter != nil {
		if nextOpts := gameFilterOptionsForProfileWithCoexist(p, m.coex); m.activeGFOpts.DSCPQoS != nextOpts.DSCPQoS {
			m.gameFilter.SetDSCPQoS(nextOpts.DSCPQoS)
			m.activeGFOpts.DSCPQoS = nextOpts.DSCPQoS
		}
	}
	return m.startLocked(p, needGF)
}

// ErrPausedAntiCheat is returned whenever automatic start, profile apply, or synthesis
// is blocked because Kordon is paused for an active kernel anti-cheat.
var ErrPausedAntiCheat = errors.New("движок на паузе из-за активного античита")

// Start launches winws2.exe (at HIGH_PRIORITY_CLASS) and, when GameFilterMode=="handshake",
// Kordon's Handshake-Only Dynamic GameFilter. Refuses atomically while paused for anti-cheat.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startLocked(m.profile, true)
}

// ForceStart explicitly clears an anti-cheat pause (used only on intentional manual user Start)
// and launches winws2.exe + GameFilter.
func (m *Manager) ForceStart() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pausedAC = false
	m.pausedBy = ""
	return m.startLocked(m.profile, true)
}

// StartProbeProcess launches an isolated ephemeral winws2.exe strictly covering ProbePortBase..ProbePortMax
// WITHOUT stopping or touching the active winws2.exe or GameFilter/ECMP engine (0 ms user interruption!).
// The returned stopFn cleanly kills and reaps only the probe process.
func (m *Manager) StartProbeProcess(args []string) (func(), error) {
	m.mu.Lock()
	if m.pausedAC {
		by := m.pausedBy
		m.mu.Unlock()
		return nil, fmt.Errorf("%w (%s)", ErrPausedAntiCheat, by)
	}
	engDir := m.EngineDir
	prof := m.profile.Clone()
	m.mu.Unlock()

	if err := EnsureUserLists(engDir, prof); err != nil {
		return nil, err
	}
	ensureTCPTimestamps()

	binDir := filepath.Join(engDir, "bin")
	winwsExe := filepath.Join(binDir, "winws2.exe")

	cmd := exec.Command(winwsExe, args...)
	cmd.Dir = binDir
	configureWinwsProcess(cmd)
	outBuf := &limitedTailBuffer{maxBytes: 4096}
	cmd.Stderr = outBuf
	cmd.Stdout = outBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("probe winws2 start failed: %w", err)
	}

	done := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(done)
	}()

	var killOnce sync.Once
	killOnly := func() {
		killOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
			}
			time.Sleep(80 * time.Millisecond)
		})
	}

	m.mu.Lock()
	if m.pausedAC {
		by := m.pausedBy
		m.mu.Unlock()
		killOnly()
		return nil, fmt.Errorf("%w (%s)", ErrPausedAntiCheat, by)
	}
	m.probeSeq++
	mySeq := m.probeSeq
	m.probeStop = killOnly
	m.mu.Unlock()

	clearProbe := func() {
		m.mu.Lock()
		if m.probeSeq == mySeq {
			m.probeStop = nil
		}
		m.mu.Unlock()
	}

	select {
	case <-done:
		clearProbe()
		detail := strings.TrimSpace(outBuf.String())
		if len(detail) > 200 {
			detail = detail[len(detail)-200:]
		}
		if exitErr != nil {
			return nil, fmt.Errorf("probe winws2 exited: %v (%s)", exitErr, detail)
		}
		return nil, fmt.Errorf("probe winws2 exited early (%s)", detail)
	case <-time.After(400 * time.Millisecond):
		log.Printf("[synth] запущен параллельный probe winws2.exe (PID=%d | порты %d..%d — основной обход не прерывается!)",
			cmd.Process.Pid, ProbePortBase, ProbePortMax)
		stopFn := func() {
			clearProbe()
			killOnly()
		}
		return stopFn, nil
	}
}

// StartWithProfile temporarily runs winws2.exe with an explicit profile during synthesis probing
// (does not churn the dynamic GameFilter handle across rapid synthesis trials).
func (m *Manager) StartWithProfile(p Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.startLocked(p, false)
}

func (m *Manager) startLocked(p Profile, syncGameFilter bool) error {
	if m.pausedAC {
		return fmt.Errorf("%w (%s)", ErrPausedAntiCheat, m.pausedBy)
	}
	m.stopLocked(syncGameFilter)

	// Elevate Kordon's own scheduling priority so GameFilter & DoH DNS never get starved by games.
	elevateCurrentProcess()

	if err := EnsureUserLists(m.EngineDir, p); err != nil {
		m.lastError = err.Error()
		return err
	}
	if err := EnsureCoexistIPSet(m.EngineDir, m.coex.ExcludedServerIPs); err != nil {
		m.lastError = err.Error()
		return err
	}

	// Ensure TCP timestamps are enabled on Windows so tcp_ts=-600000 / tcp_ts_up work reliably.
	ensureTCPTimestamps()

	binDir := filepath.Join(m.EngineDir, "bin")
	winwsExe := filepath.Join(binDir, "winws2.exe")
	args := BuildWinwsArgsWithCoexist(m.EngineDir, p, m.coex)

	var lastStartErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			// Give Cygwin (cygwin1.dll) & WinDivert64.sys a brief cooldown after a transient 0xc0000142 exit
			time.Sleep(400 * time.Millisecond)
		}

		cmd := exec.Command(winwsExe, args...)
		cmd.Dir = binDir
		configureWinwsProcess(cmd) // Hidden + HIGH_PRIORITY_CLASS!
		outBuf := &limitedTailBuffer{maxBytes: 8192}
		cmd.Stderr = outBuf
		cmd.Stdout = outBuf

		if err := cmd.Start(); err != nil {
			m.lastError = fmt.Sprintf("не удалось запустить winws2.exe (нужны права Администратора): %v", err)
			return fmt.Errorf("%s", m.lastError)
		}

		done := make(chan struct{})
		var exitErr error
		m.cmd = cmd
		m.cmdDone = done
		m.running = true
		m.startedAt = time.Now()
		m.lastError = ""

		// Single owner of cmd.Wait(): closes done BEFORE acquiring m.mu so stopLocked never deadlocks
		// and never races on Process.Wait().
		go func(c *exec.Cmd, d chan struct{}) {
			err := c.Wait()
			exitErr = err
			close(d)

			m.mu.Lock()
			if m.cmd == c {
				m.running = false
				m.cmd = nil
				m.cmdDone = nil
				if err != nil && !m.pausedAC {
					m.lastError = fmt.Sprintf("winws2 завершился: %v", err)
				}
			}
			m.mu.Unlock()
		}(cmd, done)

		// Wait 400ms to verify WinDivert handle initialization succeeded without a transient Cygwin exit
		select {
		case <-done:
			m.cmd = nil
			m.cmdDone = nil
			m.running = false
			detail := strings.TrimSpace(outBuf.String())
			if len(detail) > 240 {
				detail = detail[len(detail)-240:]
			}
			if exitErr != nil {
				isWinDivertOpenErr := strings.Contains(detail, "A device which does not exist") ||
					strings.Contains(detail, "windivert: error opening") ||
					strings.Contains(exitErr.Error(), "exit status 177")
				if isWinDivertOpenErr && attempt == 0 && (syncGameFilter || m.gameFilter == nil || !m.gameFilter.Stats().Running) {
					log.Printf("[l3engine] обнаружен конфликт/зависшая служба WinDivert (код 177) — выполняется автоматический сброс драйвера и повторный запуск...")
					UnloadWinDivertDriver()
					time.Sleep(500 * time.Millisecond)
					continue
				}
				if strings.Contains(exitErr.Error(), "exit status 10") {
					lastStartErr = fmt.Errorf("winws2 не смог загрузить драйвер WinDivert (код 10): если сейчас открыта игра с античитом (Fortnite / EasyAntiCheat), закройте игру, запустите Kordon и только потом открывайте игру! [%s]", detail)
				} else if isWinDivertOpenErr {
					lastStartErr = fmt.Errorf("конфликт с драйвером WinDivert (код 177): возможно, запущен другой zapret, GoodbyeDPI или VPN. Закройте их и нажмите «Повторить» [%s]", detail)
				} else if detail != "" {
					lastStartErr = fmt.Errorf("winws2 завершился при старте: %v (%s)", exitErr, detail)
				} else {
					lastStartErr = fmt.Errorf("winws2 завершился при старте: %v", exitErr)
				}
			} else {
				lastStartErr = fmt.Errorf("winws2.exe сразу завершился — проверьте права Администратора или конфликт с другим zapret/GoodbyeDPI")
			}
			continue
		case <-time.After(400 * time.Millisecond):
			log.Printf("[l3engine] winws2.exe запущен (PID=%d | HIGH priority | YT=%s | Discord=%s | CF=%s | Games=%s | General=%s | Brain=%v | GameUDP=%s | ifIdx=%d | coexIPs=%d)",
				cmd.Process.Pid, p.YouTubeStrategy, p.DiscordStrategy, p.CloudflareStrategy, p.GamesStrategy, p.GeneralStrategy, !p.DisableAntiDropECH, p.GameFilterMode, m.coex.BoundIfIndex, len(m.coex.ExcludedServerIPs))
			if syncGameFilter {
				m.syncGameFilterLocked(p, m.coex)
			}
			return nil
		}
	}

	if lastStartErr != nil {
		m.lastError = lastStartErr.Error()
		return lastStartErr
	}
	return nil
}

// Stop terminates winws2.exe and Kordon's dynamic GameFilter cleanly.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pausedAC = false
	m.pausedBy = ""
	m.stopLocked(true)
}

// StopWinwsOnly stops only winws2.exe without disturbing Kordon's running dynamic GameFilter
// (used during synthesis direct_none checks).
func (m *Manager) StopWinwsOnly() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked(false)
}

// PauseForAntiCheat stops winws2.exe + GameFilter and unloads WinDivert driver completely until resumed.
func (m *Manager) PauseForAntiCheat(acName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pausedAC = true
	m.pausedBy = acName
	m.stopLocked(true)
	UnloadWinDivertDriver()
	log.Printf("[anticheat] Kordon поставлен на паузу и драйвер WinDivert выгружен (обнаружен %s)", acName)
}

// ResumeFromAntiCheat clears the anti-cheat pause state and restarts winws2.exe + GameFilter.
func (m *Manager) ResumeFromAntiCheat() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pausedAC {
		return nil
	}
	m.pausedAC = false
	m.pausedBy = ""
	log.Printf("[anticheat] античит закрыт — возобновление Kordon L3/L4...")
	return m.startLocked(m.profile, true)
}

func (m *Manager) stopLocked(stopGameFilter bool) {
	if stopGameFilter && m.gameFilter != nil {
		m.gameFilter.Stop()
		m.activeGFOpts = gamefilter.Options{}
	}

	probeKill := m.probeStop
	m.probeStop = nil
	if probeKill != nil {
		// Safe to invoke under m.mu: killOnly never acquires m.mu.
		probeKill()
	}

	c := m.cmd
	done := m.cmdDone
	// Disown cmd BEFORE killing so the Wait() goroutine knows this stop was intentional
	// and never records a spurious error (such as exit status 0xc0000142).
	m.cmd = nil
	m.cmdDone = nil
	m.running = false

	if c != nil && c.Process != nil {
		_ = c.Process.Kill()
		if done != nil {
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
			}
		}
		// Allow Cygwin / WinDivert64.sys a brief moment to release kernel filter handles
		time.Sleep(120 * time.Millisecond)
	}
}

// Status returns a thread-safe snapshot for the Web UI.
func (m *Manager) Status() StatusSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	pid := 0
	if m.cmd != nil && m.cmd.Process != nil && m.running {
		pid = m.cmd.Process.Pid
	}
	var gfStats gamefilter.Stats
	if m.gameFilter != nil {
		gfStats = m.gameFilter.Stats()
	}
	return StatusSnapshot{
		Running:         m.running,
		PID:             pid,
		StartedAt:       m.startedAt,
		Profile:         m.profile.Clone(),
		LastError:       m.lastError,
		PausedAntiCheat: m.pausedAC,
		PausedBy:        m.pausedBy,
		GameFilter:      gfStats,
	}
}

// ReprobeECMP triggers a live ECMP Smart-Port refresh for active Discord Voice servers without dropping the call.
func (m *Manager) ReprobeECMP() (int, int64) {
	m.mu.Lock()
	gf := m.gameFilter
	m.mu.Unlock()
	if gf == nil {
		return 0, 0
	}
	return gf.ReprobeECMP()
}

// CleanupOnExit stops winws2 + GameFilter gracefully and unloads WinDivert when ctx is cancelled.
func (m *Manager) CleanupOnExit(ctx context.Context) {
	<-ctx.Done()
	m.Stop()
	UnloadWinDivertDriver()
}
