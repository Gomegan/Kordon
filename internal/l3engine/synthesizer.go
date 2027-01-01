package l3engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

// HealthTarget is a single real-world endpoint verified through the active winws2 L3/L4 filter.
type HealthTarget struct {
	Class     ServiceClass `json:"class"`
	Name      string       `json:"name"`
	Host      string       `json:"host"`
	Port      int          `json:"port"`
	Path      string       `json:"path"`
	Check32K  bool         `json:"check_32k"`
	Check128K bool         `json:"check_128k"`
}

// HealthResult is the live check outcome for one HealthTarget.
type HealthResult struct {
	Class     ServiceClass `json:"class"`
	Name      string       `json:"name"`
	Host      string       `json:"host"`
	OK        bool         `json:"ok"`
	PingMs    int64        `json:"ping_ms,omitempty"`
	LatencyMs int64        `json:"latency_ms"`
	BytesRead int          `json:"bytes_read"`
	Error     string       `json:"error,omitempty"`
}

// ClassScore records how well one strategy family performed on a single service class.
type ClassScore struct {
	StrategyID   string `json:"strategy_id"`
	Passed       int    `json:"passed"`
	Total        int    `json:"total"`
	AvgLatencyMs int64  `json:"avg_latency_ms"`
}

// SynthesisReport summarizes a full per-service auto-synthesis run.
type SynthesisReport struct {
	StartedAt     time.Time                     `json:"started_at"`
	DurationMs    int64                         `json:"duration_ms"`
	BestProfile   Profile                       `json:"best_profile"`
	Matrix        map[ServiceClass][]ClassScore `json:"matrix"`
	FinalHealth   []HealthResult                `json:"final_health"`
	PassedTargets int                           `json:"passed_targets"`
	TotalTargets  int                           `json:"total_targets"`
}

// DefaultHealthTargets cover YouTube/GoogleVideo, Discord (Main+Gateway+CDN+Photos),
// Cloudflare CDN (16-20KB + Edge), Fortnite/Epic, and real blocked foreign/16-20KB targets.
var DefaultHealthTargets = []HealthTarget{
	{Class: ClassYouTube, Name: "YouTube Web (>128KB)", Host: "www.youtube.com", Port: 443, Path: "/", Check32K: true, Check128K: true},
	{Class: ClassYouTube, Name: "GoogleVideo", Host: "redirector.googlevideo.com", Port: 443, Path: "/"},
	{Class: ClassYouTube, Name: "YouTube Thumbnails", Host: "i.ytimg.com", Port: 443, Path: "/"},

	{Class: ClassDiscord, Name: "Discord Main (>36KB)", Host: "discord.com", Port: 443, Path: "/app", Check32K: true},
	{Class: ClassDiscord, Name: "Discord Gateway", Host: "gateway.discord.gg", Port: 443, Path: "/"},
	{Class: ClassDiscord, Name: "Discord CDN (>36KB)", Host: "cdn.discordapp.com", Port: 443, Path: "/assets/og_img_discord_home.png", Check32K: true},
	{Class: ClassDiscord, Name: "Discord Photos (>36KB)", Host: "media.discordapp.net", Port: 443, Path: "/assets/og_img_discord_home.png", Check32K: true},

	{Class: ClassCloudflare, Name: "Cloudflare 16-128KB", Host: "cdnjs.cloudflare.com", Port: 443, Path: "/ajax/libs/jquery/3.7.1/jquery.min.js", Check32K: true, Check128K: true},
	{Class: ClassCloudflare, Name: "Cloudflare Edge", Host: "www.cloudflare.com", Port: 443, Path: "/"},
	{Class: ClassCloudflare, Name: "X / Twitter (>24KB)", Host: "x.com", Port: 443, Path: "/home", Check32K: true},

	{Class: ClassGames, Name: "Epic Games Store (>24KB)", Host: "store.epicgames.com", Port: 443, Path: "/", Check32K: true},
	{Class: ClassGames, Name: "Epic Store Covers (CDN)", Host: "cdn1.epicgames.com", Port: 443, Path: "/"},
	{Class: ClassGames, Name: "Fortnite Matchmaking", Host: "account-public-service-prod.ol.epicgames.com", Port: 443, Path: "/"},
	{Class: ClassGames, Name: "Roblox Web (>36KB)", Host: "www.roblox.com", Port: 443, Path: "/", Check32K: true},
	{Class: ClassGames, Name: "Roblox CDN / Images (>36KB)", Host: "sc0ak.rbxcdn.com", Port: 443, Path: "/test-50kb.png", Check32K: true},

	{Class: ClassGeneral, Name: "Instagram (>36KB)", Host: "www.instagram.com", Port: 443, Path: "/", Check32K: true},
	{Class: ClassGeneral, Name: "Wintun.net (128KB block)", Host: "www.wintun.net", Port: 443, Path: "/builds/wintun-0.14.1.zip", Check32K: true, Check128K: true},
}

var allSynthClasses = []ServiceClass{ClassYouTube, ClassDiscord, ClassCloudflare, ClassGames, ClassGeneral}

// Synthesizer benchmarks all orthogonal zapret2 strategy families through real WinDivert packets
// (preferring zero-restart parallel source-port multiplexing with automatic sequential fallback),
// picks the Top-3 winners per service/CDN class, persists them, and activates the unified profile.
type Synthesizer struct {
	Manager          *Manager
	Resolver         *dns.Resolver
	ISPStore         *ISPProfileStore
	IsGameRunning    func() string   // optional callback returning active game name so Watchdog stays silent mid-match
	ShouldStop       func() bool     // optional callback returning true when user paused/stopped protection
	OnProfileApplied func(Profile)   // optional callback fired after Synthesize persists/applies a new best profile

	running          atomic.Bool
	probeInsecureTLS bool // test-only hook for localhost self-signed TLS stall tests

	mu            sync.RWMutex
	activeCancel  context.CancelFunc
	progress      string
	progressStep  int
	progressTotal int
	lastReport    *SynthesisReport
	lastHealth    []HealthResult
	lastHealthAt  time.Time
}

// ErrSynthStopped is returned when synthesis is aborted because the user paused/stopped protection.
var ErrSynthStopped = errors.New("синтез отменён: защита приостановлена пользователем")

// Cancel immediately aborts any in-flight Synthesize call.
func (s *Synthesizer) Cancel() {
	if s == nil {
		return
	}
	s.mu.RLock()
	fn := s.activeCancel
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// NewSynthesizer creates a Synthesizer attached to a winws2 Manager and DoH Resolver.
func NewSynthesizer(mgr *Manager, res *dns.Resolver) *Synthesizer {
	return &Synthesizer{
		Manager:  mgr,
		Resolver: res,
	}
}

func (s *Synthesizer) IsSynthesizing() bool {
	return s.running.Load()
}

func (s *Synthesizer) Progress() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.progress
}

func (s *Synthesizer) ProgressStep() (step, total int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.progressStep, s.progressTotal
}

func (s *Synthesizer) LastReport() *SynthesisReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastReport
}

func (s *Synthesizer) LastHealth() ([]HealthResult, time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]HealthResult, len(s.lastHealth))
	copy(out, s.lastHealth)
	return out, s.lastHealthAt
}

// CheckHealth probes all DefaultHealthTargets against the currently active winws2 configuration.
func (s *Synthesizer) CheckHealth(ctx context.Context) []HealthResult {
	results := s.probeTargets(ctx, DefaultHealthTargets)
	s.mu.Lock()
	s.lastHealth = results
	s.lastHealthAt = time.Now()
	s.mu.Unlock()
	return results
}

// Synthesize evaluates every strategy family in Catalog across all 5 service/CDN classes,
// selects Top-3 per class for live circular self-healing, persists the profile, and activates it.
func (s *Synthesizer) Synthesize(parentCtx context.Context) (*SynthesisReport, error) {
	if !s.running.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("синтез уже выполняется")
	}
	ctx, cancel := context.WithCancel(parentCtx)
	s.mu.Lock()
	s.activeCancel = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.running.Store(false)
		s.mu.Lock()
		s.activeCancel = nil
		s.progress = ""
		s.progressStep = 0
		s.progressTotal = 0
		s.mu.Unlock()
	}()

	if s.ShouldStop != nil && s.ShouldStop() {
		return nil, ErrSynthStopped
	}
	if s.Manager.Status().PausedAntiCheat {
		return nil, fmt.Errorf("синтез отменён: %w", ErrPausedAntiCheat)
	}

	startAll := time.Now()
	baseProfile := s.Manager.Profile()
	matrix := map[ServiceClass][]ClassScore{
		ClassYouTube:    {},
		ClassDiscord:    {},
		ClassCloudflare: {},
		ClassGames:      {},
		ClassGeneral:    {},
	}

	var resolveForSynth func(context.Context, string) ([]net.IP, error)
	if s.Resolver != nil {
		resolveForSynth = func(rCtx context.Context, host string) ([]net.IP, error) {
			res, err := s.Resolver.Resolve(rCtx, host, false)
			if err != nil || res == nil {
				return nil, err
			}
			return res.IPs, nil
		}
	}
	synthTargets := buildSynthesisTargets(ctx, baseProfile.BlockedYTClusters, resolveForSynth)

	// Pre-resolve DNS via DoH once so probes measure pure L3/L4 bypass effectiveness & speed.
	if s.Resolver != nil {
		for _, t := range synthTargets {
			_, _ = s.Resolver.Resolve(ctx, t.Host, false)
		}
	}

	parallelOK := false
	probeArgs, slotMap := BuildProbeWinwsArgsWithIfIndex(s.Manager.EngineDir, Catalog, s.Manager.CoexistOptions().BoundIfIndex)
	if stopProbe, perr := s.Manager.StartProbeProcess(probeArgs); perr == nil {
		func() {
			defer stopProbe()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[synth] panic in synthesizeParallel: %v", r)
				}
			}()
			s.synthesizeParallel(ctx, slotMap, synthTargets, matrix)
		}()
		parallelOK = ctx.Err() == nil
	} else if errors.Is(perr, ErrPausedAntiCheat) || s.Manager.Status().PausedAntiCheat {
		return nil, fmt.Errorf("синтез отменён: %w", ErrPausedAntiCheat)
	} else {
		log.Printf("[synth] параллельный режим недоступен (%v) — переход на последовательный подбор", perr)
	}

	if !parallelOK && ctx.Err() == nil {
		if s.ShouldStop != nil && s.ShouldStop() {
			return nil, ErrSynthStopped
		}
		// Reset matrix cleanly before sequential fallback
		for _, cls := range allSynthClasses {
			matrix[cls] = nil
		}
		if err := s.synthesizeSequential(ctx, baseProfile, synthTargets, matrix); err != nil {
			return nil, err
		}
	}
	if s.ShouldStop != nil && s.ShouldStop() {
		return nil, ErrSynthStopped
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Manager.Status().PausedAntiCheat {
		return nil, fmt.Errorf("синтез отменён: %w", ErrPausedAntiCheat)
	}

	// Select Top-3 winners per class for live circular self-healing!
	ytTop := pickTopForClass(ClassYouTube, matrix[ClassYouTube], baseProfile.YouTubeStrategy, 3)
	dcTop := pickTopForClass(ClassDiscord, matrix[ClassDiscord], baseProfile.DiscordStrategy, 3)
	cfTop := pickTopForClass(ClassCloudflare, matrix[ClassCloudflare], baseProfile.CloudflareStrategy, 3)
	gmTop := pickTopForClass(ClassGames, matrix[ClassGames], baseProfile.GamesStrategy, 3)
	genTop := pickTopForClass(ClassGeneral, matrix[ClassGeneral], baseProfile.GeneralStrategy, 3)

	fallbacks := map[ServiceClass][]string{
		ClassYouTube:    ytTop,
		ClassDiscord:    dcTop,
		ClassCloudflare: cfTop,
		ClassGeneral:    genTop,
	}
	if gmTop[0] != "direct_none" {
		gmFallbacks := make([]string, 0, len(gmTop))
		for _, id := range gmTop {
			if id != "direct_none" {
				gmFallbacks = append(gmFallbacks, id)
			}
		}
		if len(gmFallbacks) > 0 {
			fallbacks[ClassGames] = gmFallbacks
		}
	}

	// Re-fetch current profile so concurrent user toggles/exclusions made during synthesis are preserved.
	cur := s.Manager.Profile()
	best := cur.Clone()
	best.YouTubeStrategy = ytTop[0]
	best.DiscordStrategy = dcTop[0]
	best.CloudflareStrategy = cfTop[0]
	best.GamesStrategy = gmTop[0]
	best.GeneralStrategy = genTop[0]
	best.FallbackStrategies = fallbacks
	best.SynthVersion = CurrentSynthVersion
	best.LastSynthesized = time.Now()

	s.setProgressStep(len(Catalog), len(Catalog), "Применение лучшей конфигурации...")
	if s.ShouldStop != nil && s.ShouldStop() {
		return nil, ErrSynthStopped
	}
	if s.Manager.Status().Running && !winwsProfileChanged(cur, best) {
		if err := SaveProfile(s.Manager.ProfilePath, best); err != nil {
			return nil, err
		}
		s.Manager.mu.Lock()
		s.Manager.profile = best.Clone()
		s.Manager.mu.Unlock()
	} else {
		if err := s.Manager.ApplyProfileAndEnsureRunning(best); err != nil {
			if errors.Is(err, ErrPausedAntiCheat) {
				return nil, err
			}
			return nil, err
		}
		FlushWindowsDNS()
		// Brief settle window so newly started winws2.exe finishes WinDivert/Lua init before final health probe
		timer := time.NewTimer(450 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}

	if s.ISPStore != nil {
		if sig := DetectNetworkSignature(); sig.Key != "" {
			_ = s.ISPStore.Save(sig, best)
		}
	}
	if s.OnProfileApplied != nil {
		s.OnProfileApplied(best.Clone())
	}

	finalHealth := s.CheckHealth(ctx)
	passedTotal := 0
	var failedHosts []string
	for _, h := range finalHealth {
		if h.OK {
			passedTotal++
		} else {
			failedHosts = append(failedHosts, h.Host)
		}
	}

	rep := &SynthesisReport{
		StartedAt:     startAll,
		DurationMs:    time.Since(startAll).Milliseconds(),
		BestProfile:   best,
		Matrix:        matrix,
		FinalHealth:   finalHealth,
		PassedTargets: passedTotal,
		TotalTargets:  len(finalHealth),
	}

	s.mu.Lock()
	s.lastReport = rep
	s.progress = ""
	s.progressStep = 0
	s.progressTotal = 0
	s.mu.Unlock()

	if len(failedHosts) > 0 {
		log.Printf("[synth] синтез завершён за %d ms (parallel=%v)! Профиль: YT=%s | Discord=%s | CF=%s | Games=%s | General=%s (%d/%d целей OK | fail: %s)",
			rep.DurationMs, parallelOK, best.YouTubeStrategy, best.DiscordStrategy, best.CloudflareStrategy, best.GamesStrategy, best.GeneralStrategy,
			passedTotal, len(finalHealth), strings.Join(failedHosts, ", "))
	} else {
		log.Printf("[synth] синтез завершён за %d ms (parallel=%v)! Профиль: YT=%s | Discord=%s | CF=%s | Games=%s | General=%s (%d/%d целей OK)",
			rep.DurationMs, parallelOK, best.YouTubeStrategy, best.DiscordStrategy, best.CloudflareStrategy, best.GamesStrategy, best.GeneralStrategy,
			passedTotal, len(finalHealth))
	}
	return rep, nil
}

var synthYouTubeGGCGroups = [][]string{
	{"rr3---sn-5go7yner.googlevideo.com", "rr2---sn-5go7yner.googlevideo.com"},
	{"rr1---sn-4g5e6nze.googlevideo.com", "rr2---sn-4g5e6nze.googlevideo.com"},
}

func buildSynthesisTargets(ctx context.Context, blockedClusters []string, resolveFn func(context.Context, string) ([]net.IP, error)) []HealthTarget {
	out := append([]HealthTarget(nil), DefaultHealthTargets...)
	if resolveFn == nil {
		return out
	}

	blockedSet := make(map[string]bool, len(blockedClusters))
	for _, raw := range blockedClusters {
		if cid := dns.NormalizeYTClusterID(raw); cid != "" {
			blockedSet[cid] = true
		} else if norm := strings.ToLower(strings.TrimSpace(raw)); norm != "" {
			blockedSet[norm] = true
		}
	}

	for _, group := range synthYouTubeGGCGroups {
		for _, host := range group {
			cluster := dns.GoogleVideoClusterPrefix(host)
			if cluster != "" && blockedSet[cluster] {
				continue
			}
			rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ips, err := resolveFn(rCtx, host)
			cancel()
			if err != nil {
				continue
			}
			hasPublicV4 := false
			for _, ip := range ips {
				v4 := ip.To4()
				if v4 != nil && !v4.IsLoopback() && !v4.IsPrivate() && !v4.IsUnspecified() {
					hasPublicV4 = true
					break
				}
			}
			if hasPublicV4 {
				out = append(out, HealthTarget{
					Class: ClassYouTube,
					Name:  "YouTube EU Video CDN",
					Host:  host,
					Port:  443,
					Path:  "/generate_204",
				})
				break
			}
		}
	}
	return out
}

func (s *Synthesizer) synthesizeParallel(ctx context.Context, slotMap map[string]int, synthTargets []HealthTarget, matrix map[ServiceClass][]ClassScore) {
	type stratJob struct {
		idx     int
		spec    StrategySpec
		slot    int
		targets []HealthTarget
	}
	var jobs []stratJob
	for i, spec := range Catalog {
		slot, ok := slotMap[spec.ID]
		if !ok {
			continue
		}
		tgts := synthTargets
		if spec.ID == "direct_none" {
			tgts = filterTargets(synthTargets, ClassGames)
		}
		jobs = append(jobs, stratJob{idx: i, spec: spec, slot: slot, targets: tgts})
	}

	totalJobs := len(jobs)
	s.setProgressStep(0, totalJobs, fmt.Sprintf("Параллельный подбор %d стратегий без обрыва сети…", totalJobs))

	results := make([]map[ServiceClass]ClassScore, len(Catalog))
	var completed atomic.Int32

	type probeTask struct {
		jobPos int
		tIdx   int
		round  int
		tgt    HealthTarget
	}
	type jobState struct {
		job         stratJob
		slotCounter uint32
		jobFails    atomic.Int32
		r1          []HealthResult
		r2          []HealthResult
		shouldRetry func(ServiceClass) bool
		twg         sync.WaitGroup
	}

	states := make([]*jobState, len(jobs))
	totalTasks := 0
	for i, j := range jobs {
		st := &jobState{
			job:         j,
			slotCounter: uint32(time.Now().UnixNano() % ProbePortStride),
			r1:          make([]HealthResult, len(j.targets)),
			r2:          make([]HealthResult, len(j.targets)),
		}
		allowRetryDirect := j.spec.ID == "direct_none"
		st.shouldRetry = func(cls ServiceClass) bool {
			if allowRetryDirect {
				return true
			}
			// Skip slow retries once a strategy already failed 4+ probes; keep retry accuracy on healthy ones.
			return st.jobFails.Add(1) <= 3 && (cls == ClassYouTube || cls == ClassDiscord || cls == ClassCloudflare || cls == ClassGames)
		}
		st.twg.Add(len(j.targets) * 2)
		states[i] = st
		totalTasks += len(j.targets) * 2
	}

	taskCh := make(chan probeTask, totalTasks)
	for i, st := range states {
		for tIdx, tgt := range st.job.targets {
			taskCh <- probeTask{jobPos: i, tIdx: tIdx, round: 1, tgt: tgt}
			taskCh <- probeTask{jobPos: i, tIdx: tIdx, round: 2, tgt: tgt}
		}
	}
	close(taskCh)

	workers := 32
	if totalTasks < workers {
		workers = totalTasks
	}
	var poolWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		poolWG.Add(1)
		go func() {
			defer poolWG.Done()
			for task := range taskCh {
				st := states[task.jobPos]
				res := s.probeOneFromSlotCond(ctx, task.tgt, st.job.slot, &st.slotCounter, st.shouldRetry)
				if task.round == 1 {
					st.r1[task.tIdx] = res
				} else {
					st.r2[task.tIdx] = res
				}
				st.twg.Done()
			}
		}()
	}

	var scoreWG sync.WaitGroup
	for _, st := range states {
		scoreWG.Add(1)
		go func(st *jobState) {
			defer scoreWG.Done()
			st.twg.Wait()
			j := st.job
			classScores := make(map[ServiceClass]ClassScore, len(allSynthClasses))
			if j.spec.ID == "direct_none" {
				classScores[ClassGames] = scoreClassPair(ClassGames, j.spec.ID, st.r1, st.r2, true)
			} else {
				for _, cls := range allSynthClasses {
					classScores[cls] = scoreClassPair(cls, j.spec.ID, st.r1, st.r2, false)
				}
			}
			results[j.idx] = classScores

			done := int(completed.Add(1))
			s.setProgressStep(done, totalJobs, fmt.Sprintf("Параллельный подбор: %d из %d (%s)", done, totalJobs, j.spec.Name))
		}(st)
	}
	poolWG.Wait()
	scoreWG.Wait()

	// Append scores in deterministic Catalog order
	for i := range Catalog {
		csMap := results[i]
		if csMap == nil {
			continue
		}
		for _, cls := range allSynthClasses {
			if sc, ok := csMap[cls]; ok {
				matrix[cls] = append(matrix[cls], sc)
			}
		}
	}
}

func (s *Synthesizer) synthesizeSequential(ctx context.Context, baseProfile Profile, synthTargets []HealthTarget, matrix map[ServiceClass][]ClassScore) error {
	for i, spec := range Catalog {
		if s.ShouldStop != nil && s.ShouldStop() {
			return ErrSynthStopped
		}
		if ctx.Err() != nil {
			break
		}
		if s.Manager.Status().PausedAntiCheat {
			return fmt.Errorf("синтез прерван: %w", ErrPausedAntiCheat)
		}
		if spec.ID == "direct_none" {
			s.setProgressStep(len(Catalog)-1, len(Catalog), "Проверка прямого доступа для игр...")
			s.Manager.StopWinwsOnly()
			gameTargets := filterTargets(synthTargets, ClassGames)
			r1 := s.probeTargetsWithAttempts(ctx, gameTargets, 3, true)
			r2 := s.probeTargetsWithAttempts(ctx, gameTargets, 3, true)
			matrix[ClassGames] = append(matrix[ClassGames], scoreClassPair(ClassGames, spec.ID, r1, r2, true))
			continue
		}

		s.setProgressStep(i+1, len(Catalog), fmt.Sprintf("Подбор %d из %d: %s", i+1, len(Catalog)-1, spec.Name))
		log.Printf("[synth] [%d/%d] тестирование семейства %s (%s)...", i+1, len(Catalog)-1, spec.ID, spec.Name)

		trial := baseProfile
		trial.YouTubeStrategy = spec.ID
		trial.DiscordStrategy = spec.ID
		trial.CloudflareStrategy = spec.ID
		trial.GamesStrategy = spec.ID
		trial.GeneralStrategy = spec.ID
		trial.FallbackStrategies = nil
		trial.DisableAntiDropECH = true // isolate single strategy family cleanly

		if err := s.Manager.StartWithProfile(trial); err != nil {
			if errors.Is(err, ErrPausedAntiCheat) {
				return fmt.Errorf("синтез прерван: %w", err)
			}
			log.Printf("[synth] не удалось запустить winws2 для %s: %v", spec.ID, err)
			return err
		}

		r1 := s.probeTargets(ctx, synthTargets)
		r2 := s.probeTargets(ctx, synthTargets)
		for _, cls := range allSynthClasses {
			matrix[cls] = append(matrix[cls], scoreClassPair(cls, spec.ID, r1, r2, false))
		}
	}
	return nil
}

func scoreClassPair(cls ServiceClass, stratID string, r1, r2 []HealthResult, directBonus bool) ClassScore {
	var passed, total int
	var sumLat int64
	for idx, r := range r1 {
		if r.Class != cls {
			continue
		}
		total += 2
		if r.OK {
			passed++
			sumLat += r.LatencyMs
		}
		if r2[idx].OK {
			passed++
			sumLat += r2[idx].LatencyMs
		}
	}
	var avg int64
	if passed > 0 {
		avg = sumLat / int64(passed)
	}
	// Prefer direct_none on ties (zero interference with Epic covers & game ping!)
	if directBonus && avg > 25 {
		avg -= 25
	}
	return ClassScore{
		StrategyID:   stratID,
		Passed:       passed,
		Total:        total,
		AvgLatencyMs: avg,
	}
}

// watchdogCanaryTargets are lightweight endpoints checked by RunWatchdog
// so background monitoring NEVER causes bandwidth spikes or ping jitter.
var watchdogCanaryTargets = []HealthTarget{
	{Class: ClassYouTube, Name: "YouTube Web", Host: "www.youtube.com", Port: 443, Path: "/robots.txt"},
	{Class: ClassDiscord, Name: "Discord Main (>36KB)", Host: "discord.com", Port: 443, Path: "/app", Check32K: true},
	{Class: ClassDiscord, Name: "Discord CDN (>36KB)", Host: "cdn.discordapp.com", Port: 443, Path: "/assets/og_img_discord_home.png", Check32K: true},
	{Class: ClassDiscord, Name: "Discord Photos (>36KB)", Host: "media.discordapp.net", Port: 443, Path: "/assets/og_img_discord_home.png", Check32K: true},
	{Class: ClassCloudflare, Name: "X / Twitter (>24KB)", Host: "x.com", Port: 443, Path: "/home", Check32K: true},
}

// watchdogFailStale reports whether a prior single Watchdog failure is too old
// (e.g. from before a 20-minute game pause or PC sleep) to count as consecutive.
func watchdogFailStale(lastFailAt, now time.Time, interval time.Duration) bool {
	if lastFailAt.IsZero() {
		return false
	}
	maxAge := interval * 2
	if maxAge < 10*time.Minute {
		maxAge = 10 * time.Minute
	}
	return now.Sub(lastFailAt) > maxAge
}

// RunWatchdog periodically verifies live service health using lightweight canaries and triggers
// automatic re-synthesis only if TSPU breaks YouTube/Discord/X twice in a row while no game is running.
func (s *Synthesizer) RunWatchdog(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 4 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	consecutiveFails := 0
	var lastFailAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st := s.Manager.Status()
			if st.PausedAntiCheat {
				consecutiveFails = 0
				lastFailAt = time.Time{}
				continue
			}
			if !st.Running || !st.Profile.WatchdogEnabled || s.IsSynthesizing() {
				continue
			}
			if s.IsGameRunning != nil && s.IsGameRunning() != "" {
				// Never carry a pre-match single failure across an entire game session
				consecutiveFails = 0
				lastFailAt = time.Time{}
				continue
			}

			health := s.probeTargets(ctx, watchdogCanaryTargets)
			criticalDown := 0
			var failedHosts []string
			for _, h := range health {
				if !h.OK {
					criticalDown++
					failedHosts = append(failedHosts, h.Host)
				}
			}
			if criticalDown >= 1 {
				now := time.Now()
				if consecutiveFails > 0 && watchdogFailStale(lastFailAt, now, interval) {
					consecutiveFails = 0
				}
				consecutiveFails++
				lastFailAt = now
				log.Printf("[watchdog] обнаружена деградация %d/%d ключевых сервисов (подряд: %d/2 | fail: %s)",
					criticalDown, len(watchdogCanaryTargets), consecutiveFails, strings.Join(failedHosts, ", "))
				if consecutiveFails >= 2 {
					st2 := s.Manager.Status()
					if !st2.Running || st2.PausedAntiCheat || !st2.Profile.WatchdogEnabled {
						consecutiveFails = 0
						lastFailAt = time.Time{}
						continue
					}
					if s.IsGameRunning != nil && s.IsGameRunning() != "" {
						consecutiveFails = 0
						lastFailAt = time.Time{}
						continue
					}
					consecutiveFails = 0
					lastFailAt = time.Time{}
					log.Printf("[watchdog] запуск автоматического ре-синтеза стратегий...")
					_, _ = s.Synthesize(ctx)
				}
			} else {
				consecutiveFails = 0
				lastFailAt = time.Time{}
			}
		}
	}
}

func (s *Synthesizer) setProgressStep(step, total int, msg string) {
	s.mu.Lock()
	s.progressStep = step
	s.progressTotal = total
	s.progress = msg
	s.mu.Unlock()
}

func filterTargets(all []HealthTarget, cls ServiceClass) []HealthTarget {
	var out []HealthTarget
	for _, t := range all {
		if t.Class == cls {
			out = append(out, t)
		}
	}
	return out
}

func pickWinner(scores []ClassScore, fallback string) string {
	return pickWinnerForClass("", scores, fallback)
}

func isFakeStrategy(id string) bool {
	return id != "seqovl_clean" && id != "hostfakesplit_ts" && id != "direct_none"
}

// isCleanCFStrategy penalizes fake_rst_disorder (adds 1.3s stalls and throttles CF) and
// fake_badsum_disorder (bad TCP checksum fakes are dropped by many home routers/NATs, causing
// occasional 30s Discord gateway WebSocket stalls) on Passed ties for Discord and Cloudflare.
func isCleanCFStrategy(id string) bool {
	return id != "fake_rst_disorder" && id != "fake_badsum_disorder"
}

// ytStrategyTier ranks hop-independent YouTube strategies on Passed ties (lower is better):
//   Tier 0: fake_sochi_disorder, fake_seqack_disorder (tcp_seq=-10000 + tcp_ack=-66000 + zero4 + multidisorder;
//           proven reliable across both RU and strict EU GGC 74.125.* nodes without relying on TCP timestamps).
//   Tier 1: fakeddisorder_ts, fake_ts_sferum (tcp_ts=-600000 + multidisorder/seqovl).
//   Tier 2: all other strategies (including in-order fakedsplit_clean, fake_ts_up, AutoTTL/badsum/MD5/syndata).
// Any strategy with a strictly higher Passed score still wins #1 unconditionally.
func ytStrategyTier(id string) int {
	switch id {
	case "fake_sochi_disorder", "fake_seqack_disorder":
		return 0
	case "fakeddisorder_ts", "fake_ts_sferum":
		return 1
	default:
		return 2
	}
}

func strategyMechanismFamily(id string) string {
	switch id {
	case "fake_ts_sferum", "fake_ts_up", "fakedsplit_clean", "fakeddisorder_ts":
		return "tcp_ts"
	case "fake_sochi_disorder", "fake_seqack_disorder":
		return "seqack"
	case "fake_clone_autottl", "fake_clone_md5":
		return "clone"
	case "fake_tcpseg_md5":
		return "tcpseg_md5"
	case "fake_autottl_disorder":
		return "autottl"
	case "fake_badsum_disorder":
		return "badsum"
	case "fake_rst_disorder":
		return "rst"
	case "fake_syndata_disorder":
		return "syndata"
	case "hostfakesplit_ts":
		return "hostfakesplit"
	case "seqovl_clean":
		return "seqovl_clean"
	case "direct_none":
		return "direct"
	default:
		return id
	}
}

// generalStrategyTier prefers hop-independent TCP-layer fooling strategies on ClassGeneral
// Passed ties so nearby 3-5 hop CDN edges (e.g. Akamai 2.16.21.x) never depend on AutoTTL
// and consumer routers never drop badsum/fake-RST packets.
func generalStrategyTier(id string) int {
	switch id {
	case "fake_sochi_disorder", "fake_seqack_disorder", "fake_ts_up", "fake_ts_sferum",
		"fake_tcpseg_md5", "fake_clone_md5", "fakeddisorder_ts", "fakedsplit_clean",
		"seqovl_clean", "hostfakesplit_ts":
		return 0
	case "fake_badsum_disorder", "fake_rst_disorder":
		return 2
	default:
		return 1
	}
}

func classPriorityTier(cls ServiceClass, sc ClassScore) int {
	if sc.Passed <= 0 {
		return 99
	}
	switch cls {
	case ClassYouTube:
		return ytStrategyTier(sc.StrategyID)
	case ClassGames:
		if sc.StrategyID == "direct_none" {
			return 0
		}
		if isAkamaiSafeStrategy(sc.StrategyID) {
			return 1
		}
		return 2
	case ClassDiscord, ClassCloudflare:
		clean := isCleanCFStrategy(sc.StrategyID)
		fake := isFakeStrategy(sc.StrategyID)
		switch {
		case clean && fake:
			return 0
		case clean:
			return 1
		case fake:
			return 2
		default:
			return 3
		}
	case ClassGeneral:
		return generalStrategyTier(sc.StrategyID)
	default:
		return 0
	}
}

func pickWinnerForClass(cls ServiceClass, scores []ClassScore, fallback string) string {
	return pickTopForClass(cls, scores, fallback, 1)[0]
}

// pickTopForClass ranks strategy scores (higher Passed, hop-independent TCP fooling on YouTube ties,
// direct/Akamai-safe preference on Games ties, fake/clean preference on Discord/Cloudflare ties,
// then lower AvgLatencyMs) and returns up to maxN distinct winning strategy IDs.
// Within each contiguous (Passed, classPriorityTier) bucket, slots prefer orthogonal mechanism
// families before filling remaining slots in strict latency order, keeping slot #1 untouched.
func pickTopForClass(cls ServiceClass, scores []ClassScore, fallback string, maxN int) []string {
	if maxN <= 0 {
		maxN = 1
	}
	if len(scores) == 0 {
		if fallback == "" {
			return []string{Catalog[0].ID}
		}
		return []string{fallback}
	}

	ranked := make([]ClassScore, len(scores))
	copy(ranked, scores)
	preferFake := cls == ClassDiscord || cls == ClassCloudflare
	preferDirect := cls == ClassGames
	preferHopIndependentYT := cls == ClassYouTube
	preferHopIndependentGeneral := cls == ClassGeneral

	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.Passed != b.Passed {
			return a.Passed > b.Passed
		}
		if a.Passed > 0 && preferHopIndependentYT {
			at, bt := ytStrategyTier(a.StrategyID), ytStrategyTier(b.StrategyID)
			if at != bt {
				return at < bt
			}
		}
		if a.Passed > 0 && preferHopIndependentGeneral {
			at, bt := generalStrategyTier(a.StrategyID), generalStrategyTier(b.StrategyID)
			if at != bt {
				return at < bt
			}
		}
		if a.Passed > 0 && preferDirect {
			ad, bd := a.StrategyID == "direct_none", b.StrategyID == "direct_none"
			if ad != bd {
				return ad
			}
			as, bs := isAkamaiSafeStrategy(a.StrategyID), isAkamaiSafeStrategy(b.StrategyID)
			if as != bs {
				return as
			}
		}
		if a.Passed > 0 && preferFake {
			if cls == ClassCloudflare || cls == ClassDiscord {
				ac, bc := isCleanCFStrategy(a.StrategyID), isCleanCFStrategy(b.StrategyID)
				if ac != bc {
					return ac
				}
			}
			af, bf := isFakeStrategy(a.StrategyID), isFakeStrategy(b.StrategyID)
			if af != bf {
				return af
			}
		}
		aLat, bLat := a.AvgLatencyMs, b.AvgLatencyMs
		if aLat <= 0 {
			aLat = 1<<62 - 1
		}
		if bLat <= 0 {
			bLat = 1<<62 - 1
		}
		return aLat < bLat
	})

	if ranked[0].Passed <= 0 && fallback != "" {
		return []string{fallback}
	}

	seen := make(map[string]bool, maxN)
	usedFamilies := make(map[string]bool, maxN)
	out := make([]string, 0, maxN)
	for start := 0; start < len(ranked) && len(out) < maxN; {
		if len(out) > 0 && ranked[start].Passed <= 0 {
			break
		}
		tier := classPriorityTier(cls, ranked[start])
		passed := ranked[start].Passed
		end := start + 1
		for end < len(ranked) && ranked[end].Passed == passed && classPriorityTier(cls, ranked[end]) == tier {
			end++
		}
		// Pass 1: pick distinct mechanism families within the same quality bucket.
		for _, sc := range ranked[start:end] {
			if sc.StrategyID == "" || seen[sc.StrategyID] {
				continue
			}
			fam := strategyMechanismFamily(sc.StrategyID)
			if usedFamilies[fam] {
				continue
			}
			seen[sc.StrategyID] = true
			usedFamilies[fam] = true
			out = append(out, sc.StrategyID)
			if len(out) >= maxN {
				break
			}
		}
		// Pass 2: fill any remaining slots in strict latency order from this bucket.
		for _, sc := range ranked[start:end] {
			if len(out) >= maxN {
				break
			}
			if sc.StrategyID == "" || seen[sc.StrategyID] {
				continue
			}
			seen[sc.StrategyID] = true
			out = append(out, sc.StrategyID)
		}
		start = end
	}
	if len(out) == 0 {
		if fallback == "" {
			return []string{Catalog[0].ID}
		}
		return []string{fallback}
	}
	return out
}

func (s *Synthesizer) probeTargets(ctx context.Context, targets []HealthTarget) []HealthResult {
	return s.probeTargetsWithRetry(ctx, targets, false)
}

func (s *Synthesizer) probeTargetsWithRetry(ctx context.Context, targets []HealthTarget, forceRetry bool) []HealthResult {
	return s.probeTargetsWithAttempts(ctx, targets, 2, forceRetry)
}

func (s *Synthesizer) probeTargetsWithAttempts(ctx context.Context, targets []HealthTarget, maxAttempts int, forceRetry bool) []HealthResult {
	out := make([]HealthResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)

	for i, t := range targets {
		wg.Add(1)
		go func(idx int, tgt HealthTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[idx] = s.probeOneFromSlotAttempts(ctx, tgt, -1, nil, maxAttempts, func(cls ServiceClass) bool {
				return forceRetry || cls == ClassYouTube || cls == ClassDiscord || cls == ClassCloudflare
			})
		}(i, t)
	}
	wg.Wait()
	return out
}

func (s *Synthesizer) probeOneFromSlotCond(ctx context.Context, t HealthTarget, slot int, slotCounter *uint32, shouldRetry func(ServiceClass) bool) HealthResult {
	maxAttempts := 2
	// Give direct_none (slot 0 in parallel synth) 3 attempts so one unlucky congested Rostelecom
	// ECMP TCP port does not falsely disqualify direct_none for ClassGames.
	if slot == 0 {
		maxAttempts = 3
	}
	return s.probeOneFromSlotAttempts(ctx, t, slot, slotCounter, maxAttempts, shouldRetry)
}

func (s *Synthesizer) probeOneFromSlotAttempts(ctx context.Context, t HealthTarget, slot int, slotCounter *uint32, maxAttempts int, shouldRetry func(ServiceClass) bool) HealthResult {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var last HealthResult
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			last.Error = ctx.Err().Error()
			return last
		}
		last = s.probeAttempt(ctx, t, slot, slotCounter)
		if last.OK {
			return last
		}
		if attempt+1 < maxAttempts && shouldRetry != nil && shouldRetry(t.Class) {
			timer := time.NewTimer(220 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				last.Error = ctx.Err().Error()
				return last
			}
			continue
		}
		break
	}
	return last
}

func (s *Synthesizer) dialWithOptionalSlot(ctx context.Context, targetAddr string, slot int, slotCounter *uint32) (net.Conn, error) {
	var boundIfIdx uint32
	if s.Manager != nil {
		boundIfIdx = s.Manager.CoexistOptions().BoundIfIndex
	}
	ctrl := netif.ControlBindPublicDial(boundIfIdx)
	if slot < 0 || slotCounter == nil {
		return (&net.Dialer{Timeout: 3000 * time.Millisecond, Control: ctrl}).DialContext(ctx, "tcp", targetAddr)
	}

	var lastErr error
	for retry := 0; retry < ProbePortStride; retry++ {
		if retry >= 16 {
			break
		}
		off := int(atomic.AddUint32(slotCounter, 1)-1) % ProbePortStride
		port := ProbePortBase + slot*ProbePortStride + off
		dialer := &net.Dialer{
			Timeout:   3000 * time.Millisecond,
			LocalAddr: &net.TCPAddr{IP: net.IPv4zero, Port: port},
			Control:   ctrl,
		}
		conn, err := dialer.DialContext(ctx, "tcp4", targetAddr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		errLower := strings.ToLower(err.Error())
		if strings.Contains(errLower, "address already in use") || strings.Contains(errLower, "only one usage") || strings.Contains(errLower, "bind:") {
			continue
		}
		return nil, err
	}
	return nil, lastErr
}

func (s *Synthesizer) probeAttempt(ctx context.Context, t HealthTarget, slot int, slotCounter *uint32) HealthResult {
	res := HealthResult{
		Class: t.Class,
		Name:  t.Name,
		Host:  t.Host,
	}

	if s.Resolver == nil {
		res.Error = "dns: resolver not configured"
		return res
	}
	dnsRes, err := s.Resolver.Resolve(ctx, t.Host, false)
	if err != nil || dnsRes == nil || len(dnsRes.IPs) == 0 {
		res.Error = fmt.Sprintf("dns: %v", err)
		return res
	}

	start := time.Now()
	tcpStart := start
	dialCtx, dialCancel := context.WithTimeout(ctx, 3000*time.Millisecond)
	defer dialCancel()

	rawConn, err := s.dialWithOptionalSlot(dialCtx, net.JoinHostPort(dnsRes.IPs[0].String(), strconv.Itoa(t.Port)), slot, slotCounter)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	tcpMs := time.Since(tcpStart).Milliseconds()
	if tcpMs < 1 {
		tcpMs = 1
	}
	defer rawConn.Close()

	tlsTimeout := 3500 * time.Millisecond
	if t.Class == ClassYouTube {
		tlsTimeout = 4500 * time.Millisecond
	}
	tlsCtx, tlsCancel := context.WithTimeout(ctx, tlsTimeout)
	defer tlsCancel()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         t.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.probeInsecureTLS,
	})
	_ = rawConn.SetDeadline(time.Now().Add(tlsTimeout))
	if err := tlsConn.HandshakeContext(tlsCtx); err != nil {
		res.Error = err.Error()
		return res
	}

	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", t.Path, t.Host)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		res.Error = err.Error()
		return res
	}

	need := 512
	readWait := 2500 * time.Millisecond
	if t.Check128K {
		need = 128 * 1024
		readWait = 5500 * time.Millisecond
	} else if t.Check32K {
		need = 36 * 1024
		readWait = 4500 * time.Millisecond
	}
	overallDeadline := time.Now().Add(readWait)
	_ = rawConn.SetDeadline(overallDeadline)

	buf := make([]byte, 8192)
	total := 0
	for total < need {
		if t.Check128K {
			stallLimit := time.Now().Add(3000 * time.Millisecond)
			if stallLimit.Before(overallDeadline) {
				_ = rawConn.SetDeadline(stallLimit)
			} else {
				_ = rawConn.SetDeadline(overallDeadline)
			}
		}
		n, rerr := tlsConn.Read(buf)
		total += n
		if rerr == io.EOF {
			if t.Check128K && total < 36*1024 {
				res.BytesRead = total
				res.Error = fmt.Sprintf("short body %dB", total)
				return res
			}
			break
		}
		if rerr != nil {
			if total >= 200 && !t.Check32K && !t.Check128K {
				break
			}
			res.BytesRead = total
			if t.Check128K && total >= 16*1024 && total < need {
				res.Error = fmt.Sprintf("tspu 16-128KB stall at %dB", total)
			} else {
				res.Error = rerr.Error()
			}
			return res
		}
	}
	if total == 0 {
		res.Error = "empty response"
		return res
	}

	res.OK = true
	res.PingMs = tcpMs
	res.BytesRead = total
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

// SiteStrategyResult holds the outcome of probing one catalog strategy against a single user-specified host.
type SiteStrategyResult struct {
	StrategyID   string `json:"strategy_id"`
	StrategyName string `json:"strategy_name"`
	OK           bool   `json:"ok"`
	PingMs       int64  `json:"ping_ms,omitempty"`
	LatencyMs    int64  `json:"latency_ms,omitempty"`
	BytesRead    int    `json:"bytes_read,omitempty"`
	Error        string `json:"error,omitempty"`
}

// SiteProbeReport summarizes a zero-restart parallel probe of ALL catalog strategies against one domain.
type SiteProbeReport struct {
	Host             string               `json:"host"`
	ResolvedIP       string               `json:"resolved_ip,omitempty"`
	TargetClass      ServiceClass         `json:"target_class"`
	DurationMs       int64                `json:"duration_ms"`
	PassedCount      int                  `json:"passed_count"`
	TotalCount       int                  `json:"total_count"`
	BestStrategyID   string               `json:"best_strategy_id,omitempty"`
	BestStrategyName string               `json:"best_strategy_name,omitempty"`
	BestLatencyMs    int64                `json:"best_latency_ms,omitempty"`
	Summary          string               `json:"summary"`
	Results          []SiteStrategyResult `json:"results"`
}

func classifyHostForStrategy(host string, ip net.IP) ServiceClass {
	h := strings.ToLower(strings.TrimSpace(host))
	for _, dom := range []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com"} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return ClassYouTube
		}
	}
	for _, dom := range []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return ClassDiscord
		}
	}
	for _, dom := range []string{"roblox.com", "rbxcdn.com", "epicgames.com", "epicgames.dev", "fortnite.com"} {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return ClassGames
		}
	}
	if IsCloudflareIP(ip) {
		return ClassCloudflare
	}
	return ClassGeneral
}

// ProbeSiteStrategies runs a fast (~3-4s) zero-restart parallel test of ALL catalog strategies
// against a single domain via isolated probe ports 41000..42999 (never disrupts active Discord/YouTube/games!).
func (s *Synthesizer) ProbeSiteStrategies(ctx context.Context, rawHost string) (*SiteProbeReport, error) {
	host := NormalizeHostInput(rawHost)
	if host == "" {
		return nil, fmt.Errorf("некорректный адрес сайта")
	}
	if !s.running.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("сейчас уже выполняется подбор стратегий — дождитесь окончания")
	}
	defer s.running.Store(false)

	if s.Manager.Status().PausedAntiCheat {
		return nil, fmt.Errorf("тест стратегий недоступен: активна пауза античита")
	}
	if s.Resolver == nil {
		return nil, fmt.Errorf("DNS-резолвер не инициализирован")
	}
	probeCtx, probeCancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.activeCancel = probeCancel
	s.mu.Unlock()
	defer func() {
		probeCancel()
		s.mu.Lock()
		s.activeCancel = nil
		s.mu.Unlock()
	}()

	startAll := time.Now()
	dnsRes, err := s.Resolver.Resolve(probeCtx, host, false)
	if err != nil || dnsRes == nil || len(dnsRes.IPs) == 0 {
		return nil, fmt.Errorf("не удалось определить IP для %s: %v", host, err)
	}
	resolvedIP := dnsRes.IPs[0]
	targetClass := classifyHostForStrategy(host, resolvedIP)

	boundIfIdx := s.Manager.CoexistOptions().BoundIfIndex
	probeArgs, slotMap := BuildProbeWinwsArgsWithIfIndex(s.Manager.EngineDir, Catalog, boundIfIdx)
	stopProbe, perr := s.Manager.StartProbeProcess(probeArgs)
	if perr != nil {
		return nil, fmt.Errorf("не удалось запустить изолированный тест стратегий: %v", perr)
	}
	defer stopProbe()

	probePath := "/"
	for _, ht := range DefaultHealthTargets {
		if strings.EqualFold(ht.Host, host) && ht.Path != "" {
			probePath = ht.Path
			break
		}
	}
	tgt := HealthTarget{
		Class:    targetClass,
		Name:     host,
		Host:     host,
		Port:     443,
		Path:     probePath,
		Check32K: true,
	}

	results := make([]SiteStrategyResult, len(Catalog))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 14)

	for i, spec := range Catalog {
		slot, ok := slotMap[spec.ID]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(idx int, sp StrategySpec, sl int) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[synth] panic in ProbeSiteStrategies worker: %v", r)
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()
			var counter uint32 = uint32((time.Now().UnixNano() + int64(idx*7)) % ProbePortStride)
			hr := s.probeAttempt(probeCtx, tgt, sl, &counter)
			results[idx] = SiteStrategyResult{
				StrategyID:   sp.ID,
				StrategyName: sp.Name,
				OK:           hr.OK,
				PingMs:       hr.PingMs,
				LatencyMs:    hr.LatencyMs,
				BytesRead:    hr.BytesRead,
				Error:        hr.Error,
			}
		}(i, spec, slot)
	}
	wg.Wait()

	// Rank results: OK first -> non-direct preferred if direct didn't beat it unless direct is fastest & OK ->
	// multi-fake preferred on Cloudflare/Discord ties -> lowest LatencyMs.
	ranked := make([]SiteStrategyResult, 0, len(results))
	passed := 0
	for _, r := range results {
		if r.StrategyID == "" {
			continue
		}
		if r.OK {
			passed++
		}
		ranked = append(ranked, r)
	}
	preferFake := targetClass == ClassCloudflare || targetClass == ClassDiscord
	preferAkamaiSafe := targetClass == ClassGames
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.OK != b.OK {
			return a.OK
		}
		if !a.OK {
			return a.BytesRead > b.BytesRead
		}
		if preferAkamaiSafe {
			as, bs := isAkamaiSafeStrategy(a.StrategyID), isAkamaiSafeStrategy(b.StrategyID)
			if as != bs {
				return as
			}
		}
		if preferFake {
			af, bf := isFakeStrategy(a.StrategyID), isFakeStrategy(b.StrategyID)
			if af != bf {
				return af
			}
		}
		return a.LatencyMs < b.LatencyMs
	})

	rep := &SiteProbeReport{
		Host:        host,
		ResolvedIP:  resolvedIP.String(),
		TargetClass: targetClass,
		DurationMs:  time.Since(startAll).Milliseconds(),
		PassedCount: passed,
		TotalCount:  len(ranked),
		Results:     ranked,
	}

	// Pick best non-direct strategy (or direct_none if ONLY direct worked!)
	for _, r := range ranked {
		if r.OK && r.StrategyID != "direct_none" {
			rep.BestStrategyID = r.StrategyID
			rep.BestStrategyName = r.StrategyName
			rep.BestLatencyMs = r.LatencyMs
			break
		}
	}
	if rep.BestStrategyID == "" && len(ranked) > 0 && ranked[0].OK {
		rep.BestStrategyID = ranked[0].StrategyID
		rep.BestStrategyName = ranked[0].StrategyName
		rep.BestLatencyMs = ranked[0].LatencyMs
	}

	if rep.PassedCount == 0 {
		rep.Summary = fmt.Sprintf("Ни одна из %d DPI-стратегий не пробила %s (IP %s) — сайт заблокирован по IP или нужен прокси/VPN.", rep.TotalCount, host, resolvedIP)
	} else if rep.BestStrategyID == "direct_none" {
		rep.Summary = fmt.Sprintf("%s открывается напрямую (%d мс) — добавьте его в «Исключения».", host, rep.BestLatencyMs)
	} else {
		rep.Summary = fmt.Sprintf("Пробито %d/%d стратегий! Лучшая для %s: %s (%d мс).", rep.PassedCount, rep.TotalCount, host, rep.BestStrategyName, rep.BestLatencyMs)
	}
	return rep, nil
}
