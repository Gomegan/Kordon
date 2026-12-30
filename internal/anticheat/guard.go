package anticheat

import (
	"context"
	"log"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"kordon/internal/winsys"
)

// Guard monitors Windows processes using zero-spawn Win32 snapshots for:
// 1. Strict kernel anti-cheats that dislike WinDivert64.sys (FACEIT AC, Riot Vanguard)
// 2. Active VPN TUN clients (Ambi, sing-box, xray, WireGuard, OpenVPN, WARP)
// 3. Running online games (Fortnite, CS2, Dota 2, Valorant, Apex, etc.) so Watchdog pauses mid-match!
// 4. Conflicting bypass services (old zapret, GoodbyeDPI) scanned lazily every 60s.
type Guard struct {
	StrictProcesses map[string]string // lowercase exe -> display name
	GameProcesses   map[string]string // lowercase exe -> display name

	mu                sync.RWMutex
	detectedAntiCheat string
	activeVPN         string
	activeGame        string
	conflicts         []string
	lastServiceScan   time.Time
}

// NewGuard initializes the Anti-Cheat & Game Guard.
func NewGuard() *Guard {
	return &Guard{
		StrictProcesses: map[string]string{
			"faceitclient.exe":            "FACEIT Anti-Cheat",
			"faceitservice.exe":           "FACEIT Anti-Cheat Service",
			"vgc.exe":                     "Riot Vanguard",
			"valorant-win64-shipping.exe": "Riot Vanguard",
		},
		GameProcesses: map[string]string{
			"fortniteclient-win64-shipping.exe": "Fortnite",
			"cs2.exe":                           "Counter-Strike 2",
			"dota2.exe":                         "Dota 2",
			"valorant-win64-shipping.exe":       "VALORANT",
			"r5apex.exe":                        "Apex Legends",
			"overwatch.exe":                     "Overwatch 2",
			"tslgame.exe":                       "PUBG",
			"escapefromtarkov.exe":              "Escape from Tarkov",
			"rustclient.exe":                    "Rust",
			"rocketleague.exe":                  "Rocket League",
			"gta5.exe":                          "GTA V",
			"project8.exe":                      "Deadlock",
			"deadlock.exe":                      "Deadlock",
			"cod.exe":                           "Call of Duty",
			"bf2042.exe":                        "Battlefield 2042",
			"helldivers2.exe":                   "Helldivers 2",
			"marvel-win64-shipping.exe":         "Marvel Rivals",
			"rainbowsix.exe":                    "Rainbow Six Siege",
			"destiny2.exe":                      "Destiny 2",
			"dayz_x64.exe":                      "DayZ",
			"worldoftanks.exe":                "World of Tanks",
			"aces.exe":                        "War Thunder",
			"robloxplayerbeta.exe":            "Roblox",
			"league of legends.exe":           "League of Legends",
			"deadbydaylight-win64-shipping.exe": "Dead by Daylight",
			"huntgame.exe":                    "Hunt: Showdown",
			"discovery.exe":                   "THE FINALS",
			"squadgame.exe":                   "Squad",
			"arma3_x64.exe":                   "Arma 3",
			"warframe.x64.exe":                "Warframe",
			"pathofexile_x64.exe":             "Path of Exile",
			"pathofexilesteam.exe":            "Path of Exile",
			"wow.exe":                         "World of Warcraft",
			"wowclassic.exe":                  "World of Warcraft Classic",
			"genshinimpact.exe":               "Genshin Impact",
			"starrail.exe":                    "Honkai: Star Rail",
			"zenlesszonezero.exe":             "Zenless Zone Zero",
			"palworld-win64-shipping.exe":     "Palworld",
			"eldenring.exe":                   "Elden Ring",
			"phasmophobia.exe":                "Phasmophobia",
			"lethal company.exe":              "Lethal Company",
			"arena_breakout_infinite.exe":     "Arena Breakout: Infinite",
			"arcraiders-win64-shipping.exe":   "ARC Raiders",
			"minecraft.windows.exe":           "Minecraft Bedrock",
			"minecraft.exe":                   "Minecraft",
			"windows10universal.exe":          "Roblox",
			"csgo.exe":                        "Counter-Strike",
		},
	}
}

// Status reports current detected strict anti-cheat, active VPN TUN, running game, and conflicting services.
type Status struct {
	DetectedAntiCheat string   `json:"detected_anticheat,omitempty"`
	ActiveVPN         string   `json:"active_vpn,omitempty"`
	ActiveGame        string   `json:"active_game,omitempty"`
	Conflicts         []string `json:"conflicts"`
}

func (g *Guard) Status() Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	cp := make([]string, len(g.conflicts))
	copy(cp, g.conflicts)
	return Status{
		DetectedAntiCheat: g.detectedAntiCheat,
		ActiveVPN:         g.activeVPN,
		ActiveGame:        g.activeGame,
		Conflicts:         cp,
	}
}

// ActiveGame returns the display name of any currently running monitored game (or empty string).
func (g *Guard) ActiveGame() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.activeGame
}

// ScanOnce inspects running processes via native Win32 Toolhelp32 snapshot (zero process spawns!),
// and refreshes conflicting Windows service checks at most once per minute.
func (g *Guard) ScanOnce() Status {
	if runtime.GOOS != "windows" {
		return Status{}
	}
	procs, err := listProcessNamesLower()
	if err != nil {
		// Fail-safe: on transient Win32 snapshot failure preserve previous status so we NEVER
		// mistakenly resume WinDivert while a strict anti-cheat is still running.
		log.Printf("[anticheat] предупреждение: сбой снимка процессов (%v) — сохраняем текущее состояние", err)
		return g.Status()
	}

	ac := ""
	for exe, name := range g.StrictProcesses {
		if _, ok := procs[exe]; ok {
			ac = name
			break
		}
	}

	game := ""
	for exe, name := range g.GameProcesses {
		if _, ok := procs[exe]; ok {
			game = name
			break
		}
	}

	vpn := detectActiveVPNFromMap(procs)

	g.mu.RLock()
	needSvcScan := g.lastServiceScan.IsZero() || time.Since(g.lastServiceScan) >= 60*time.Second
	conf := g.conflicts
	g.mu.RUnlock()

	if needSvcScan && game == "" {
		conf = detectConflictingServices()
	}

	g.mu.Lock()
	g.detectedAntiCheat = ac
	g.activeVPN = vpn
	g.activeGame = game
	if needSvcScan && game == "" {
		g.conflicts = conf
		g.lastServiceScan = time.Now()
	}
	outConf := make([]string, len(g.conflicts))
	copy(outConf, g.conflicts)
	g.mu.Unlock()

	return Status{
		DetectedAntiCheat: ac,
		ActiveVPN:         vpn,
		ActiveGame:        game,
		Conflicts:         outConf,
	}
}

// Watch periodically checks for strict anti-cheats and running games with zero child-process overhead.
func (g *Guard) Watch(ctx context.Context, isEnabled func() bool, onPause func(acName string), onResume func()) {
	g.WatchWithState(ctx, isEnabled, false, nil, onPause, onResume)
}

// WatchWithState is like Watch, but accepts initial paused state and an optional isPaused sync callback
// so startup anti-cheat pauses and manual stops never desynchronize the watcher.
func (g *Guard) WatchWithState(ctx context.Context, isEnabled func() bool, initialPaused bool, isPaused func() bool, onPause func(acName string), onResume func()) {
	if runtime.GOOS != "windows" {
		return
	}
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	paused := initialPaused
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st := g.ScanOnce()
			if !isEnabled() {
				if paused {
					paused = false
				}
				continue
			}
			if paused && isPaused != nil && !isPaused() {
				paused = false
			}
			if st.DetectedAntiCheat != "" && !paused {
				paused = true
				if onPause != nil {
					onPause(st.DetectedAntiCheat)
				}
			} else if st.DetectedAntiCheat == "" && paused {
				paused = false
				if onResume != nil {
					onResume()
				}
			}
		}
	}
}

type vpnSpec struct {
	exe      string
	name     string
	services []string // optional Windows service names/prefixes to stop gracefully first
}

var knownVPNSpecs = []vpnSpec{
	{exe: "ambi.exe", name: "Ambi VPN", services: []string{"AmbiService"}},
	{exe: "rf-vpn-runner.exe", name: "Ambi VPN", services: []string{"AmbiService"}},
	{exe: "sing-box.exe", name: "sing-box TUN"},
	{exe: "xray.exe", name: "Xray VPN"},
	{exe: "v2rayn.exe", name: "v2rayN"},
	{exe: "hiddify.exe", name: "Hiddify VPN"},
	{exe: "hiddifycli.exe", name: "Hiddify VPN"},
	{exe: "nekobox.exe", name: "NekoBox"},
	{exe: "nekoray.exe", name: "NekoRay"},
	{exe: "clash-verge.exe", name: "Clash Verge", services: []string{"clash_verge_service"}},
	{exe: "mihomo.exe", name: "Clash / Mihomo"},
	{exe: "amneziawg.exe", name: "AmneziaWG", services: []string{"AmneziaWGTunnel$"}},
	{exe: "amneziavpn.exe", name: "AmneziaVPN", services: []string{"AmneziaVPN-service"}},
	{exe: "wireguard.exe", name: "WireGuard", services: []string{"WireGuardTunnel$"}},
	{exe: "openvpn.exe", name: "OpenVPN", services: []string{"OpenVPNService", "OpenVPNServiceInteractive"}},
	{exe: "openvpn-gui.exe", name: "OpenVPN"},
	{exe: "warp-svc.exe", name: "Cloudflare WARP", services: []string{"CloudflareWARP"}},
	{exe: "cloudflare warp.exe", name: "Cloudflare WARP", services: []string{"CloudflareWARP"}},
	{exe: "vpnclient_x64.exe", name: "SoftEther VPN", services: []string{"SEVPNCLIENT", "vpnclient"}},
	{exe: "vpnclient_x86.exe", name: "SoftEther VPN", services: []string{"SEVPNCLIENT", "vpnclient"}},
	{exe: "vpncmgr_x64.exe", name: "SoftEther VPN"},
	{exe: "outline.exe", name: "Outline VPN", services: []string{"OutlineService"}},
	{exe: "radminvpn.exe", name: "Radmin VPN", services: []string{"RvControlSvc"}},
}

func detectActiveVPNFromMap(procs map[string]struct{}) string {
	var active []string
	seen := make(map[string]bool, len(knownVPNSpecs))
	for _, v := range knownVPNSpecs {
		if _, ok := procs[v.exe]; ok && !seen[v.name] {
			seen[v.name] = true
			active = append(active, v.name)
		}
	}
	return strings.Join(active, ", ")
}

// FilterCoexistingVPNs removes VPN process labels that belong to an actively coordinated
// coexistence client (such as Ambi VPN's sing-box TUN and Xray bridge) while preserving
// any unrelated uncoordinated VPN warnings.
func FilterCoexistingVPNs(activeVPN, coexApp string) string {
	if activeVPN == "" || coexApp != "Ambi VPN" {
		return activeVPN
	}
	var kept []string
	for _, part := range strings.Split(activeVPN, ",") {
		name := strings.TrimSpace(part)
		switch name {
		case "", "Ambi VPN", "sing-box TUN", "Xray VPN":
			continue
		default:
			kept = append(kept, name)
		}
	}
	return strings.Join(kept, ", ")
}

func findMatchingVPNServices(prefix string) []string {
	if !strings.HasSuffix(prefix, "$") {
		return []string{prefix}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winsys.SystemBinary("sc.exe"), "query", "type=", "service", "state=", "active")
	hideWindowCmd(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var matches []string
	upperPref := strings.ToUpper(prefix)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(line), "SERVICE_NAME:") {
			continue
		}
		name := strings.TrimSpace(line[len("SERVICE_NAME:"):])
		if strings.HasPrefix(strings.ToUpper(name), upperPref) {
			matches = append(matches, name)
		}
	}
	return matches
}

func isCoexistingVPNSpec(spec vpnSpec, coexApp string) bool {
	if coexApp != "Ambi VPN" {
		return false
	}
	switch spec.name {
	case "Ambi VPN", "sing-box TUN", "Xray VPN":
		return true
	default:
		return false
	}
}

// StopConflictingVPNs gracefully stops running Windows services and terminates detected
// competing VPN client processes (ONLY from knownVPNSpecs currently active in memory).
func (g *Guard) StopConflictingVPNs() ([]string, error) {
	return g.StopConflictingVPNsForCoexistence("")
}

// StopConflictingVPNsForCoexistence is like StopConflictingVPNs but skips processes and services
// belonging to an actively coordinated coexistence VPN (e.g. Ambi VPN + sing-box + Xray bridge).
func (g *Guard) StopConflictingVPNsForCoexistence(coexApp string) ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	procs, err := listProcessNamesLower()
	if err != nil {
		return nil, err
	}
	var stoppedNames []string
	seenName := make(map[string]bool)
	seenSvc := make(map[string]bool)
	seenExe := make(map[string]bool)

	for _, spec := range knownVPNSpecs {
		if isCoexistingVPNSpec(spec, coexApp) {
			continue
		}
		if _, running := procs[spec.exe]; !running {
			continue
		}
		if !seenName[spec.name] {
			seenName[spec.name] = true
			stoppedNames = append(stoppedNames, spec.name)
		}
		for _, svcPat := range spec.services {
			for _, svc := range findMatchingVPNServices(svcPat) {
				if svc == "" || seenSvc[svc] {
					continue
				}
				seenSvc[svc] = true
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				stopCmd := exec.CommandContext(ctx, winsys.SystemBinary("sc.exe"), "stop", svc)
				hideWindowCmd(stopCmd)
				_ = stopCmd.Run()
				cancel()
			}
		}
		if !seenExe[spec.exe] {
			seenExe[spec.exe] = true
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			killCmd := exec.CommandContext(ctx, winsys.SystemBinary("taskkill.exe"), "/F", "/IM", spec.exe)
			hideWindowCmd(killCmd)
			_ = killCmd.Run()
			cancel()
		}
	}

	if len(stoppedNames) > 0 {
		time.Sleep(450 * time.Millisecond)
	}
	g.ScanOnce()
	return stoppedNames, nil
}

func detectConflictingServices() []string {
	candidates := []string{"zapret", "GoodbyeDPI", "discordfix_zapret", "winws1", "winws2"}
	return detectConflictingServicesPlatform(candidates)
}

// StopConflictingServices stops running competing DPI bypass services (zapret, GoodbyeDPI, etc.)
// and sets them to manual start so they stop hijacking WinDivert64.sys.
func (g *Guard) StopConflictingServices() ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	svcs := detectConflictingServices()
	var stopped []string
	for _, svc := range svcs {
		ctx1, cancel1 := context.WithTimeout(context.Background(), 3*time.Second)
		stopCmd := exec.CommandContext(ctx1, winsys.SystemBinary("sc.exe"), "stop", svc)
		hideWindowCmd(stopCmd)
		_ = stopCmd.Run()
		cancel1()

		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		cfgCmd := exec.CommandContext(ctx2, winsys.SystemBinary("sc.exe"), "config", svc, "start=", "demand")
		hideWindowCmd(cfgCmd)
		_ = cfgCmd.Run()
		cancel2()
		stopped = append(stopped, svc)
	}
	if len(stopped) > 0 {
		time.Sleep(350 * time.Millisecond)
	}
	g.mu.Lock()
	g.lastServiceScan = time.Time{}
	g.mu.Unlock()
	g.ScanOnce()
	return stopped, nil
}
