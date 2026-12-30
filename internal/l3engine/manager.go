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
	EngineDir      string
	ProfilePath    string
	ActiveGameFunc func() string
	OnFatalCrash   func(error)

	// profileMu serializes read-modify-write profile mutations (lock order: profileMu -> mu).
	profileMu sync.Mutex
	listsMu   sync.Mutex

	mu                sync.Mutex
	cmd               *exec.Cmd
	cmdDone           chan struct{}
	probeStop         func()
	probeSeq          uint64
	probeStarting     bool
	probeStartCond    *sync.Cond
	gameFilter        *gamefilter.Engine
	activeGFOpts      gamefilter.Options
	coex              CoexistOptions
	running           bool
	userStopped       bool
	engineGen         uint64
	crashCount        int
	superviseCancel   context.CancelFunc
	superviseBackoffs []time.Duration
	superviseUptimeOK time.Duration
	profile           Profile
	startedAt         time.Time
	lastError         string
	pausedAC          bool   // paused automatically by Anti-Cheat Guard
	pausedBy          string // name of anti-cheat process that triggered pause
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
	m := &Manager{
		EngineDir:         engineDir,
		ProfilePath:       profilePath,
		profile:           p,
		gameFilter:        gamefilter.NewEngine(),
		superviseBackoffs: []time.Duration{1 * time.Second, 3 * time.Second, 8 * time.Second},
		superviseUptimeOK: 2 * time.Minute,
	}
	m.probeStartCond = sync.NewCond(&m.mu)
	return m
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
			msg := fmt.Sprintf("gamefilter: %v", gerr)
			if m.lastError == "" {
				m.lastError = msg
			} else if !strings.Contains(m.lastError, gerr.Error()) {
				m.lastError = m.lastError + "; " + msg
			}
			log.Printf("[gamefilter] предупреждение при запуске Handshake-Only фильтра: %v", gerr)
			return
		}
		m.activeGFOpts = opts
		return
	}
	m.gameFilter.Stop()
	m.activeGFOpts = gamefilter.Options{}
}

// MutateProfile performs a serialized, validated read-modify-write profile update.
// Lock order is strictly profileMu -> mu. Returns the persisted profile clone.
func (m *Manager) MutateProfile(fn func(*Profile) error) (Profile, error) {
	m.profileMu.Lock()
	defer m.profileMu.Unlock()

	m.mu.Lock()
	next := m.profile.Clone()
	m.mu.Unlock()

	if err := fn(&next); err != nil {
		return Profile{}, err
	}
	if err := next.ValidateAndNormalize(); err != nil {
		return Profile{}, err
	}
	if err := SaveProfile(m.ProfilePath, next); err != nil {
		return Profile{}, err
	}
	if err := m.applyUpdatedProfile(next); err != nil {
		return next.Clone(), err
	}
	return next.Clone(), nil
}

// UpdateProfile persists a new profile and restarts only the subsystems whose settings changed
// (so adding Telegram proxies/excluded domains or changing TCP strategies never drops Discord voice/games!).
func (m *Manager) UpdateProfile(p Profile) error {
	m.profileMu.Lock()
	defer m.profileMu.Unlock()

	p = p.Clone()
	if err := p.ValidateAndNormalize(); err != nil {
		return err
	}
	if err := SaveProfile(m.ProfilePath, p); err != nil {
		return err
	}
	return m.applyUpdatedProfile(p)
}

func (m *Manager) applyUpdatedProfile(p Profile) error {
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
// Checks pausedAC under m.mu BEFORE persisting so paused anti-cheat sessions stay untouched.
func (m *Manager) ApplyProfileAndEnsureRunning(p Profile) error {
	m.profileMu.Lock()
	defer m.profileMu.Unlock()

	p = p.Clone()
	if err := p.ValidateAndNormalize(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pausedAC {
		return fmt.Errorf("%w (%s)", ErrPausedAntiCheat, m.pausedBy)
	}
	if err := SaveProfile(m.ProfilePath, p); err != nil {
		return err
	}
	m.userStopped = false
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
	if m.pausedAC {
		return fmt.Errorf("%w (%s)", ErrPausedAntiCheat, m.pausedBy)
	}
	m.userStopped = false
	m.crashCount = 0
	return m.startLocked(m.profile, true)
}

// ForceStart explicitly clears an anti-cheat pause (used only on intentional manual user Start)
// and launches winws2.exe + GameFilter.
func (m *Manager) ForceStart() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pausedAC = false
	m.pausedBy = ""
	m.userStopped = false
	m.crashCount = 0
	return m.startLocked(m.profile, true)
}

// StartProbeProcess launches an isolated ephemeral winws2.exe strictly covering ProbePortBase..ProbePortMax
// WITHOUT stopping or touching the active winws2.exe or GameFilter/ECMP engine (0 ms user interruption!).
// Serializes concurrent probe startups via probeStarting/probeStartCond and unloads WinDivert if
// Anti-Cheat Guard pauses Kordon mid-launch.
func (m *Manager) StartProbeProcess(args []string) (func(), error) {
	m.mu.Lock()
	if m.probeStartCond == nil {
		m.probeStartCond = sync.NewCond(&m.mu)
	}
	for m.probeStarting {
		if m.pausedAC {
			by := m.pausedBy
			m.mu.Unlock()
			return nil, fmt.Errorf("%w (%s)", ErrPausedAntiCheat, by)
		}
		m.probeStartCond.Wait()
	}
	if m.pausedAC {
		by := m.pausedBy
		m.mu.Unlock()
		return nil, fmt.Errorf("%w (%s)", ErrPausedAntiCheat, by)
	}
	m.probeStarting = true
	oldProbeKill := m.probeStop
	m.probeStop = nil
	engDir := m.EngineDir
	prof := m.profile.Clone()
	m.mu.Unlock()

	finishStarting := func() {
		m.mu.Lock()
		m.probeStarting = false
		m.probeStartCond.Broadcast()
		m.mu.Unlock()
	}

	// Terminate any prior lingering probe BEFORE starting a fresh probe process.
	if oldProbeKill != nil {
		oldProbeKill()
	}

	m.listsMu.Lock()
	listErr := EnsureUserLists(engDir, prof)
	m.listsMu.Unlock()
	if listErr != nil {
		finishStarting()
		return nil, listErr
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
		finishStarting()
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
		m.probeStarting = false
		m.probeStartCond.Broadcast()
		m.mu.Unlock()
		killOnly()
		_ = UnloadWinDivertDriver()
		return nil, fmt.Errorf("%w (%s)", ErrPausedAntiCheat, by)
	}
	m.probeSeq++
	mySeq := m.probeSeq
	m.probeStop = killOnly
	m.probeStarting = false
	m.probeStartCond.Broadcast()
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

	m.listsMu.Lock()
	listErr := EnsureUserLists(m.EngineDir, p)
	coexErr := EnsureCoexistIPSet(m.EngineDir, m.coex.ExcludedServerIPs)
	m.listsMu.Unlock()
	if listErr != nil {
		m.lastError = listErr.Error()
		return listErr
	}
	if coexErr != nil {
		m.lastError = coexErr.Error()
		return coexErr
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
		m.engineGen++
		myGen := m.engineGen
		m.cmd = cmd
		m.cmdDone = done
		m.running = true
		m.startedAt = time.Now()
		m.lastError = ""

		// Single owner of cmd.Wait(): closes done BEFORE acquiring m.mu so stopLocked never deadlocks
		// and never races on Process.Wait(). Runs bounded auto-supervision on unexpected crashes.
		go func(c *exec.Cmd, d chan struct{}, gen uint64) {
			err := c.Wait()
			exitErr = err
			close(d)
			m.handleUnexpectedExit(c, gen, err)
		}(cmd, done, myGen)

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
	m.userStopped = true
	m.pausedAC = false
	m.pausedBy = ""
	m.crashCount = 0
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
	m.pausedAC = true
	m.pausedBy = acName
	m.crashCount = 0
	if m.probeStartCond != nil {
		m.probeStartCond.Broadcast()
	}
	m.stopLocked(true)
	m.mu.Unlock()
	if err := UnloadWinDivertDriver(); err != nil {
		log.Printf("[anticheat] предупреждение при выгрузке WinDivert: %v", err)
	}
	log.Printf("[anticheat] Kordon поставлен на паузу и драйвер WinDivert выгружен (обнаружен %s)", acName)
}

// ResumeFromAntiCheat clears the anti-cheat pause state and restarts winws2.exe + GameFilter.
func (m *Manager) ResumeFromAntiCheat() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pausedAC || m.userStopped {
		return nil
	}
	m.pausedAC = false
	m.pausedBy = ""
	m.crashCount = 0
	log.Printf("[anticheat] античит закрыт — возобновление Kordon L3/L4...")
	return m.startLocked(m.profile, true)
}

func (m *Manager) handleUnexpectedExit(c *exec.Cmd, gen uint64, err error) {
	m.mu.Lock()
	if m.cmd != c || m.engineGen != gen {
		m.mu.Unlock()
		return
	}
	m.running = false
	m.cmd = nil
	m.cmdDone = nil
	uptime := time.Since(m.startedAt)
	if m.pausedAC || m.userStopped {
		m.mu.Unlock()
		return
	}
	if err != nil {
		m.lastError = fmt.Sprintf("winws2 завершился: %v", err)
	} else {
		m.lastError = "winws2 завершился неожиданно"
	}

	uptimeOK := m.superviseUptimeOK
	if uptimeOK <= 0 {
		uptimeOK = 2 * time.Minute
	}
	if uptime >= uptimeOK {
		m.crashCount = 0
	}
	backoffs := m.superviseBackoffs
	if len(backoffs) == 0 {
		backoffs = []time.Duration{1 * time.Second, 3 * time.Second, 8 * time.Second}
	}
	m.crashCount++
	attempt := m.crashCount
	if attempt > len(backoffs) {
		fatalErr := fmt.Errorf("winws2 завершился %d раз подряд: %s", attempt, m.lastError)
		m.lastError = fatalErr.Error()
		m.stopLocked(true)
		cb := m.OnFatalCrash
		m.mu.Unlock()
		_ = UnloadWinDivertDriver()
		if cb != nil {
			cb(fatalErr)
		}
		return
	}

	if m.superviseCancel != nil {
		m.superviseCancel()
	}
	supCtx, cancel := context.WithCancel(context.Background())
	m.superviseCancel = cancel
	delay := backoffs[attempt-1]
	activeGameFn := m.ActiveGameFunc
	exitMsg := m.lastError
	m.mu.Unlock()

	log.Printf("[supervisor] аварийное завершение winws2 (%s) — автоперезапуск %d/%d через %v",
		exitMsg, attempt, len(backoffs), delay)

	go m.runSupervisedRestart(supCtx, gen, delay, attempt, len(backoffs), activeGameFn)
}

func (m *Manager) runSupervisedRestart(ctx context.Context, expectedGen uint64, delay time.Duration, attempt, maxAttempts int, activeGameFn func() string) {
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}

	// Never restart winws2 mid-match: wait quietly until active game exits or supervision is cancelled.
	loggedGameSkip := false
	for activeGameFn != nil {
		if ctx.Err() != nil {
			return
		}
		if g := activeGameFn(); g != "" {
			if !loggedGameSkip {
				loggedGameSkip = true
				log.Printf("[supervisor] автоперезапуск %d/%d отложен на время игры (%s)", attempt, maxAttempts, g)
			}
			gt := time.NewTimer(5 * time.Second)
			select {
			case <-ctx.Done():
				gt.Stop()
				return
			case <-gt.C:
			}
			continue
		}
		break
	}

	m.mu.Lock()
	if ctx.Err() != nil || m.pausedAC || m.userStopped || m.running || m.engineGen != expectedGen {
		m.mu.Unlock()
		return
	}
	prof := m.profile.Clone()
	err := m.startLocked(prof, true)
	if err == nil || errors.Is(err, ErrPausedAntiCheat) {
		m.mu.Unlock()
		return
	}
	m.lastError = err.Error()
	if attempt >= maxAttempts {
		fatalErr := fmt.Errorf("не удалось перезапустить winws2 (%d/%d): %w", attempt, maxAttempts, err)
		m.lastError = fatalErr.Error()
		m.stopLocked(true)
		cb := m.OnFatalCrash
		m.mu.Unlock()
		_ = UnloadWinDivertDriver()
		if cb != nil {
			cb(fatalErr)
		}
		return
	}
	m.mu.Unlock()
}

func (m *Manager) stopLocked(stopGameFilter bool) {
	m.engineGen++
	if m.probeStartCond != nil {
		m.probeStartCond.Broadcast()
	}
	if m.superviseCancel != nil {
		m.superviseCancel()
		m.superviseCancel = nil
	}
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
