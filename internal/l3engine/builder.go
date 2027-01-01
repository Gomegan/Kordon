package l3engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"kordon/internal/coexist"
	"kordon/internal/dns"
	"kordon/internal/winsys"
)

// CurrentSynthVersion is bumped whenever health checks, ranking logic, or core strategy selection
// meaningfully changes so saved profiles created by older versions automatically re-synthesize once.
const CurrentSynthVersion = 13

// Ephemeral source-port band reserved for Kordon's parallel zero-restart synthesis probe process.
// Strictly below Windows' default dynamic ephemeral range (49152..65535).
const (
	ProbePortBase   = 41000
	ProbePortStride = 100
	ProbePortMax    = 42999

	// MainWinwsRawFilter keeps the user's live winws2.exe completely disjoint from ProbePortBase..ProbePortMax.
	MainWinwsRawFilter = "(!tcp or (outbound and (tcp.SrcPort < 41000 or tcp.SrcPort > 42999)) or (inbound and (tcp.DstPort < 41000 or tcp.DstPort > 42999)))"

	// ProbeWinwsRawFilter restricts the ephemeral probe winws2.exe strictly to ProbePortBase..ProbePortMax.
	ProbeWinwsRawFilter = "(tcp and ((outbound and tcp.SrcPort >= 41000 and tcp.SrcPort <= 42999) or (inbound and tcp.DstPort >= 41000 and tcp.DstPort <= 42999)))"
)

// CoexistOptions configures physical-NIC isolation and VPN server IP exclusions for winws2 & GameFilter.
type CoexistOptions struct {
	BoundIfIndex      uint32
	ExcludedServerIPs []string
}

// BuildMainWinwsRawFilter wraps MainWinwsRawFilter with physical-NIC ifIdx isolation when boundIfIdx > 0.
func BuildMainWinwsRawFilter(boundIfIdx uint32) string {
	if boundIfIdx == 0 {
		return MainWinwsRawFilter
	}
	return fmt.Sprintf("(ifIdx == %d and not loopback and %s)", boundIfIdx, MainWinwsRawFilter)
}

// BuildProbeWinwsRawFilter wraps ProbeWinwsRawFilter with physical-NIC ifIdx isolation when boundIfIdx > 0.
func BuildProbeWinwsRawFilter(boundIfIdx uint32) string {
	if boundIfIdx == 0 {
		return ProbeWinwsRawFilter
	}
	return fmt.Sprintf("(ifIdx == %d and not loopback and %s)", boundIfIdx, ProbeWinwsRawFilter)
}

// cloudflareIPSet contains official Cloudflare IPv4 + IPv6 CIDRs for dedicated CDN strategy routing.
const cloudflareIPSet = `# Official Cloudflare IPv4 & IPv6 prefixes
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
`

// baseQUICDropDomains lists domains where QUIC (UDP 443) is routinely throttled/blocked by TSPU
// so browsers fall back to fast desynced TCP 443 immediately (and DNS strips h3 from HTTPS RR).
var baseQUICDropDomains = []string{
	"instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "threads.net",
	"discord.com", "cdn.discordapp.com", "media.discordapp.net",
	"discord-attachments-uploads-prd.storage.googleapis.com",
	"x.com", "twitter.com", "twimg.com", "vidiq.com",
	// YouTube GGC media nodes (rrN---sn-*.googlevideo.com): TSPU routinely drops UDP 443 QUIC,
	// causing 250-1500 ms Chrome HTTP/3 stalls on video start/seek while www.youtube.com stays on HTTP/3.
	"googlevideo.com",
	// Twitch web/JS/thumbnails/HLS weavers & video edges (Fastly & AWS UDP 443 routinely blackhole in RF, stalling Low-Latency streams)
	"twitch.tv", "twitchcdn.net", "jtvnw.net", "ttvnw.net", "live-video.net",
	// Telegram Mini-Apps/Web (ensure HTTP/1.1 or HTTP/2 over rescued TCP 443 edge without QUIC stalls)
	"telegram.org", "t.me", "web.telegram.org", "telegram.me", "telesco.pe",
}

var aiQUICDropDomains = []string{
	"gemini.google.com", "geminiweb-pa.clients6.google.com", "robinfrontend-pa.googleapis.com",
	"proactivebackend-pa.googleapis.com", "proactivebackend-pa.clients6.google.com",
	"assistant-s3-pa.googleapis.com", "aistudio.google.com", "generativelanguage.googleapis.com",
	"alkalimakersuite-pa.clients6.google.com", "webchannel-alkalimakersuite-pa.clients6.google.com",
	"aisandbox-pa.googleapis.com", "aitestkitchen.withgoogle.com",
	"notebooklm.google.com", "notebook.google.com", "labs.google", "jules.google.com",
	"stitch.withgoogle.com", "flow.google.com", "usercontent.goog",
	"claude.ai", "claude.com", "claude.site", "claudeusercontent.com", "anthropic.com",
	"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
	"grok.com", "x.ai", "copilot.microsoft.com", "githubcopilot.com",
	"perplexity.ai", "pplx.ai", "cursor.sh", "windsurf.com",
}

// Profile represents a synthesized per-service winws2 configuration persisted on disk.
type Profile struct {
	YouTubeStrategy    string                    `json:"youtube_strategy"`
	DiscordStrategy    string                    `json:"discord_strategy"`
	CloudflareStrategy string                    `json:"cloudflare_strategy,omitempty"`
	GamesStrategy      string                    `json:"games_strategy"`
	GeneralStrategy    string                    `json:"general_strategy"`
	FallbackStrategies map[ServiceClass][]string `json:"fallback_strategies,omitempty"`

	YouTubeWSMode       string   `json:"youtube_ws_mode"`    // "ws-disorder", "ws-disorder2", "ws-fake", "disabled"
	YouTubeQUICDrop     bool     `json:"youtube_quic_drop"`  // drop UDP 443 QUIC for YouTube/GoogleVideo to force fast TCP+wssize
	DiscordVoiceMode    string   `json:"discord_voice_mode"` // "zero_ping" (0ms 5-tuple kernel cutoff + ECMP Smart-Port), "boost" (winws2 + udplen), "standard"
	DiscordECMPDisabled bool     `json:"discord_ecmp_disabled,omitempty"`
	GameECMPDisabled    bool     `json:"game_ecmp_disabled,omitempty"`
	DSCPQoSDisabled     bool     `json:"dscp_qos_disabled,omitempty"`
	GameFilterMode      string   `json:"game_filter_mode"`           // "handshake" (default: Kordon 0ms dynamic cutoff), "off", "smart", "all"
	CoverageMode        string   `json:"coverage_mode"`              // "all_foreign" (default, no manual lists!), "autohostlist", "lists_only"
	CustomDomains       []string          `json:"custom_domains"`                  // extra user-added blocked domains
	ExcludeDomains      []string          `json:"exclude_domains"`                 // extra user-excluded domains
	ExcludeApps         []string          `json:"exclude_apps,omitempty"`          // .exe process names bypassed via winws2 v1.0.9 --applist
	PinnedStrategies    map[string]string `json:"pinned_strategies,omitempty"`     // per-domain strategy pinning (domain -> strategy ID)
	BlockedYTClusters   []string          `json:"blocked_yt_clusters,omitempty"`   // slow/throttled googlevideo sn-<cluster> IDs blocked via local DNS NXDOMAIN
	QUICDropDomains     []string          `json:"quic_drop_domains,omitempty"`     // extra domains forced from QUIC UDP 443 to TCP 443

	WatchdogEnabled     bool      `json:"watchdog_enabled"`
	AntiCheatAuto       bool      `json:"anticheat_auto"`
	SynthOnStartup      bool      `json:"synth_on_startup"`
	AIUnlockEnabled         bool      `json:"ai_unlock_enabled"`
	TwitchUnlockEnabled     bool      `json:"twitch_unlock_enabled"`
	SpotifyUnlockDisabled   bool      `json:"spotify_unlock_disabled,omitempty"`   // opt-out: Smart-DoH SNI-proxy unlock for Spotify Desktop & Web enabled by default
	DisableAntiDropECH      bool      `json:"disable_anti_drop_ech,omitempty"`      // opt-out: spoofed RST drop + circular + DNS ECH/H3 strip enabled by default
	DisableNoDriverFallback bool      `json:"disable_nodriver_fallback,omitempty"` // opt-out: zero-driver ByeDPI-grade proxy during FACEIT/Vanguard anti-cheat pause
	DiscordBadsumMigrated   bool      `json:"discord_badsum_migrated,omitempty"`   // one-time migration guard promoting a verified clean fallback ahead of fake_badsum_disorder
	GeneralAutoTTLMigrated  bool      `json:"general_autottl_migrated,omitempty"`  // one-time migration guard promoting a hop-independent fallback ahead of AutoTTL
	TGBridgeDisabled        bool      `json:"tg_bridge_disabled,omitempty"`        // opt-out: built-in MTProto -> CF WebSocket bridge enabled by default (0 CPU when idle)
	TGBridgePort            int       `json:"tg_bridge_port,omitempty"`
	TGBridgeSecret          string    `json:"tg_bridge_secret,omitempty"`
	TGBridgeWorker          string    `json:"tg_bridge_worker,omitempty"`
	TGBridgeLAN             bool      `json:"tg_bridge_lan,omitempty"`
	SynthVersion            int       `json:"synth_version,omitempty"`
	LastSynthesized         time.Time `json:"last_synthesized,omitempty"`
}

// SpotifyUnlockEnabled reports whether Smart-DoH SNI-proxy unlock for Spotify Desktop & Web is enabled (on by default).
func (p Profile) SpotifyUnlockEnabled() bool {
	return !p.SpotifyUnlockDisabled
}

// DefaultProfile returns a strong out-of-the-box profile ready for Russian ISPs.
func DefaultProfile() Profile {
	return Profile{
		YouTubeStrategy:    "fake_sochi_disorder",
		DiscordStrategy:    "fake_ts_up",
		CloudflareStrategy: "fake_clone_autottl",
		GamesStrategy:      "direct_none",
		GeneralStrategy:    "fake_ts_up",
		FallbackStrategies: map[ServiceClass][]string{
			ClassYouTube:    {"fake_sochi_disorder", "fakeddisorder_ts", "fake_seqack_disorder"},
			ClassDiscord:    {"fake_ts_up", "fake_clone_md5", "fake_sochi_disorder"},
			ClassCloudflare: {"fake_clone_autottl", "fake_ts_sferum", "fakeddisorder_ts"},
			ClassGeneral:    {"fake_ts_up", "fake_clone_autottl", "fake_sochi_disorder"},
		},
		YouTubeWSMode:       "disabled",
		DiscordVoiceMode:    "zero_ping",
		GameFilterMode:      "handshake",
		CoverageMode:        "all_foreign",
		WatchdogEnabled:     true,
		AntiCheatAuto:       true,
		SynthOnStartup:        true,
		AIUnlockEnabled:       true,
		TwitchUnlockEnabled:    true,
		DiscordBadsumMigrated:  true,
		GeneralAutoTTLMigrated: true,
	}
}

// promoteCleanDiscordFallback promotes the first verified clean fake strategy from fallbacks
// ahead of fake_badsum_disorder (keeping fake_badsum_disorder at the tail as a live backup).
func promoteCleanDiscordFallback(cur string, fallbacks []string) (string, []string, bool) {
	if cur != "fake_badsum_disorder" {
		return cur, fallbacks, false
	}
	chosen := ""
	for _, cand := range fallbacks {
		if cand == "" || cand == "fake_badsum_disorder" || !isFakeStrategy(cand) || !isCleanCFStrategy(cand) {
			continue
		}
		if FindStrategy(cand).ID == cand {
			chosen = cand
			break
		}
	}
	if chosen == "" {
		return cur, fallbacks, false
	}
	next := make([]string, 0, len(fallbacks)+1)
	seen := make(map[string]bool, len(fallbacks)+1)
	next = append(next, chosen)
	seen[chosen] = true
	for _, cand := range fallbacks {
		if cand == "" || cand == "fake_badsum_disorder" || seen[cand] {
			continue
		}
		seen[cand] = true
		next = append(next, cand)
	}
	next = append(next, "fake_badsum_disorder")
	return chosen, next, true
}

// promoteHopIndependentGeneralFallback promotes the first verified hop-independent Tier-0
// fake strategy from fallbacks ahead of fake_autottl_disorder / fake_clone_autottl.
func promoteHopIndependentGeneralFallback(cur string, fallbacks []string) (string, []string, bool) {
	if cur != "fake_autottl_disorder" && cur != "fake_clone_autottl" {
		return cur, fallbacks, false
	}
	chosen := ""
	for _, cand := range fallbacks {
		if cand == "" || cand == cur || generalStrategyTier(cand) != 0 || !isFakeStrategy(cand) {
			continue
		}
		if FindStrategy(cand).ID == cand {
			chosen = cand
			break
		}
	}
	if chosen == "" {
		return cur, fallbacks, false
	}
	next := make([]string, 0, len(fallbacks)+1)
	seen := make(map[string]bool, len(fallbacks)+1)
	next = append(next, chosen)
	seen[chosen] = true
	for _, cand := range fallbacks {
		if cand == "" || cand == cur || seen[cand] {
			continue
		}
		seen[cand] = true
		next = append(next, cand)
	}
	next = append(next, cur)
	return chosen, next, true
}

// LoadProfile reads a saved profile or returns DefaultProfile.
func LoadProfile(path string) Profile {
	p, _, _ := loadProfileWithMigration(path)
	return p
}

func loadProfileWithMigration(path string) (Profile, []string, bool) {
	def := DefaultProfile()
	raw, err := winsys.ReadFileBoundedNoReparse(path, 512<<10)
	if err != nil {
		return def, nil, false
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		if len(raw) > 0 {
			corruptPath := path + ".corrupt"
			if _, serr := os.Lstat(corruptPath); os.IsNotExist(serr) {
				_ = winsys.AtomicWriteDurable(corruptPath, raw, 0o600)
			}
		}
		return def, nil, false
	}
	if p.YouTubeStrategy == "" {
		p.YouTubeStrategy = def.YouTubeStrategy
	}
	if p.DiscordStrategy == "" {
		p.DiscordStrategy = def.DiscordStrategy
	}
	if p.GamesStrategy == "" {
		p.GamesStrategy = def.GamesStrategy
	}
	if p.GeneralStrategy == "" {
		p.GeneralStrategy = def.GeneralStrategy
	}
	if p.CloudflareStrategy == "" {
		if p.GeneralStrategy != "" {
			p.CloudflareStrategy = p.GeneralStrategy
		} else {
			p.CloudflareStrategy = def.CloudflareStrategy
		}
	}
	// Auto-migrate legacy saved profiles (v1..v11) off the old "ws-disorder" default to "disabled"
	// so existing users immediately get fast EU GGC startup without --wf-tcp-empty=1;
	// manual WS overrides saved on v12+ (or synthetic SynthVersion==0 profiles) are preserved.
	if p.SynthVersion > 0 && p.SynthVersion < 12 && p.YouTubeWSMode == "ws-disorder" {
		p.YouTubeWSMode = "disabled"
	}
	if p.YouTubeWSMode == "" {
		p.YouTubeWSMode = "disabled"
	}
	if p.DiscordVoiceMode == "" {
		p.DiscordVoiceMode = "zero_ping"
	}
	if p.GameFilterMode == "" {
		p.GameFilterMode = "handshake"
	}
	if p.CoverageMode == "" {
		p.CoverageMode = "all_foreign"
	}
	var notes []string
	var migrated bool
	if !p.DiscordBadsumMigrated {
		if nextDC, nextFB, changed := promoteCleanDiscordFallback(p.DiscordStrategy, p.FallbackStrategies[ClassDiscord]); changed {
			p.DiscordStrategy = nextDC
			if p.FallbackStrategies == nil {
				p.FallbackStrategies = make(map[ServiceClass][]string)
			}
			p.FallbackStrategies[ClassDiscord] = nextFB
			notes = append(notes, "Discord: fake_badsum_disorder -> "+nextDC)
			migrated = true
			p.DiscordBadsumMigrated = true
		} else if p.DiscordStrategy != "fake_badsum_disorder" {
			p.DiscordBadsumMigrated = true
		}
	}
	if !p.GeneralAutoTTLMigrated {
		oldGen := p.GeneralStrategy
		if nextGen, nextFB, changed := promoteHopIndependentGeneralFallback(oldGen, p.FallbackStrategies[ClassGeneral]); changed {
			p.GeneralStrategy = nextGen
			if p.FallbackStrategies == nil {
				p.FallbackStrategies = make(map[ServiceClass][]string)
			}
			p.FallbackStrategies[ClassGeneral] = nextFB
			notes = append(notes, fmt.Sprintf("General: %s -> %s", oldGen, nextGen))
			migrated = true
			p.GeneralAutoTTLMigrated = true
		} else if oldGen != "fake_autottl_disorder" && oldGen != "fake_clone_autottl" {
			p.GeneralAutoTTLMigrated = true
		}
	}
	return p, notes, migrated
}

var saveProfileMu sync.Mutex

// Clone returns a deep copy of Profile so callers never alias mutable slice or map backing arrays.
func (p Profile) Clone() Profile {
	cp := p
	if p.FallbackStrategies != nil {
		cp.FallbackStrategies = make(map[ServiceClass][]string, len(p.FallbackStrategies))
		for k, v := range p.FallbackStrategies {
			if v != nil {
				s := make([]string, len(v))
				copy(s, v)
				cp.FallbackStrategies[k] = s
			}
		}
	}
	if p.CustomDomains != nil {
		cp.CustomDomains = append([]string(nil), p.CustomDomains...)
	}
	if p.ExcludeDomains != nil {
		cp.ExcludeDomains = append([]string(nil), p.ExcludeDomains...)
	}
	if p.ExcludeApps != nil {
		cp.ExcludeApps = append([]string(nil), p.ExcludeApps...)
	}
	if p.PinnedStrategies != nil {
		cp.PinnedStrategies = make(map[string]string, len(p.PinnedStrategies))
		for k, v := range p.PinnedStrategies {
			cp.PinnedStrategies[k] = v
		}
	}
	if p.BlockedYTClusters != nil {
		cp.BlockedYTClusters = append([]string(nil), p.BlockedYTClusters...)
	}
	if p.QUICDropDomains != nil {
		cp.QUICDropDomains = append([]string(nil), p.QUICDropDomains...)
	}
	return cp
}

const maxProfileListLen = 512

// IsValidDomain reports whether raw is a syntactically valid, injection-safe DNS domain name
// (strictly lowercase/ASCII labels [a-z0-9-], >= 2 labels, <= 253 bytes, no wildcards/flags/delimiters).
func IsValidDomain(raw string) bool {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if len(s) < 3 || len(s) > 253 || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n,;:/\\@<>|?*\"'=") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isKnownStrategyID(id string, allowDirect bool) bool {
	if id == "" {
		return false
	}
	if id == "direct_none" && !allowDirect {
		return false
	}
	for _, s := range Catalog {
		if s.ID == id {
			return true
		}
	}
	return false
}

func isSafeExcludePrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return false
	}
	if pfx.Addr().Is4() {
		return pfx.Bits() >= 8
	}
	return pfx.Bits() >= 32
}

// ValidateAndNormalize validates all strategy IDs, enums, domains, CIDRs, app names, pins,
// YouTube clusters, and Telegram Bridge parameters before persisting or emitting winws2 arguments.
func (p *Profile) ValidateAndNormalize() error {
	def := DefaultProfile()

	if p.YouTubeStrategy == "" {
		p.YouTubeStrategy = def.YouTubeStrategy
	} else if !isKnownStrategyID(p.YouTubeStrategy, false) {
		return fmt.Errorf("неизвестная стратегия YouTube: %q", p.YouTubeStrategy)
	}
	if p.DiscordStrategy == "" {
		p.DiscordStrategy = def.DiscordStrategy
	} else if !isKnownStrategyID(p.DiscordStrategy, false) {
		return fmt.Errorf("неизвестная стратегия Discord: %q", p.DiscordStrategy)
	}
	if p.GeneralStrategy == "" {
		p.GeneralStrategy = def.GeneralStrategy
	} else if !isKnownStrategyID(p.GeneralStrategy, false) {
		return fmt.Errorf("неизвестная стратегия General: %q", p.GeneralStrategy)
	}
	if p.CloudflareStrategy == "" {
		p.CloudflareStrategy = p.GeneralStrategy
	} else if !isKnownStrategyID(p.CloudflareStrategy, false) {
		return fmt.Errorf("неизвестная стратегия Cloudflare: %q", p.CloudflareStrategy)
	}
	if p.GamesStrategy == "" {
		p.GamesStrategy = def.GamesStrategy
	} else if !isKnownStrategyID(p.GamesStrategy, true) {
		return fmt.Errorf("неизвестная стратегия Games: %q", p.GamesStrategy)
	}

	switch p.YouTubeWSMode {
	case "":
		p.YouTubeWSMode = "disabled"
	case "disabled", "ws-disorder", "ws-disorder2", "ws-fake":
	default:
		return fmt.Errorf("некорректный режим YouTubeWSMode: %q", p.YouTubeWSMode)
	}
	switch p.DiscordVoiceMode {
	case "":
		p.DiscordVoiceMode = "zero_ping"
	case "zero_ping", "boost", "standard":
	default:
		return fmt.Errorf("некорректный режим DiscordVoiceMode: %q", p.DiscordVoiceMode)
	}
	switch p.GameFilterMode {
	case "":
		p.GameFilterMode = "handshake"
	case "handshake", "off", "smart", "all":
	default:
		return fmt.Errorf("некорректный режим GameFilterMode: %q", p.GameFilterMode)
	}
	switch p.CoverageMode {
	case "":
		p.CoverageMode = "all_foreign"
	case "all_foreign", "autohostlist", "lists_only":
	default:
		return fmt.Errorf("некорректный режим CoverageMode: %q", p.CoverageMode)
	}

	if len(p.FallbackStrategies) > 0 {
		cleanFB := make(map[ServiceClass][]string, len(p.FallbackStrategies))
		for cls, list := range p.FallbackStrategies {
			switch cls {
			case ClassYouTube, ClassDiscord, ClassCloudflare, ClassGames, ClassGeneral:
			default:
				return fmt.Errorf("неизвестный класс FallbackStrategies: %q", cls)
			}
			if len(list) > 16 {
				return fmt.Errorf("слишком длинный список fallback для %s", cls)
			}
			seen := make(map[string]bool, len(list))
			out := make([]string, 0, len(list))
			for _, raw := range list {
				id := strings.TrimSpace(raw)
				if id == "" {
					continue
				}
				if !isKnownStrategyID(id, cls == ClassGames) {
					return fmt.Errorf("недопустимая fallback-стратегия %q для %s", id, cls)
				}
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
			if len(out) > 0 {
				cleanFB[cls] = out
			}
		}
		p.FallbackStrategies = cleanFB
	}

	cleanDomains := func(field string, in []string) ([]string, error) {
		if len(in) > maxProfileListLen {
			return nil, fmt.Errorf("слишком много записей в %s (%d > %d)", field, len(in), maxProfileListLen)
		}
		if len(in) == 0 {
			return nil, nil
		}
		seen := make(map[string]bool, len(in))
		out := make([]string, 0, len(in))
		for _, raw := range in {
			d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
			if d == "" {
				continue
			}
			if !IsValidDomain(d) {
				return nil, fmt.Errorf("некорректный домен в %s: %q", field, raw)
			}
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
		return out, nil
	}

	var err error
	if p.CustomDomains, err = cleanDomains("custom_domains", p.CustomDomains); err != nil {
		return err
	}
	if p.QUICDropDomains, err = cleanDomains("quic_drop_domains", p.QUICDropDomains); err != nil {
		return err
	}

	if len(p.ExcludeDomains) > maxProfileListLen {
		return fmt.Errorf("слишком много записей в exclude_domains (%d > %d)", len(p.ExcludeDomains), maxProfileListLen)
	}
	if len(p.ExcludeDomains) > 0 {
		seen := make(map[string]bool, len(p.ExcludeDomains))
		out := make([]string, 0, len(p.ExcludeDomains))
		for _, raw := range p.ExcludeDomains {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			if pfx, perr := netip.ParsePrefix(s); perr == nil {
				pfx = pfx.Masked()
				if !isSafeExcludePrefix(pfx) {
					return fmt.Errorf("небезопасно широкая подсеть в exclude_domains: %q", raw)
				}
				norm := pfx.String()
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
				continue
			}
			if addr, aerr := netip.ParseAddr(s); aerr == nil {
				norm := addr.Unmap().String()
				if !seen[norm] {
					seen[norm] = true
					out = append(out, norm)
				}
				continue
			}
			d := strings.TrimSuffix(strings.ToLower(s), ".")
			if !IsValidDomain(d) {
				return fmt.Errorf("некорректная запись в exclude_domains: %q", raw)
			}
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
		p.ExcludeDomains = out
	}

	if len(p.ExcludeApps) > maxProfileListLen {
		return fmt.Errorf("слишком много записей в exclude_apps (%d > %d)", len(p.ExcludeApps), maxProfileListLen)
	}
	if len(p.ExcludeApps) > 0 {
		normApps := NormalizeExcludeApps(p.ExcludeApps)
		if len(normApps) == 0 {
			p.ExcludeApps = nil
		} else {
			p.ExcludeApps = normApps
		}
	}

	if len(p.PinnedStrategies) > maxProfileListLen {
		return fmt.Errorf("слишком много записей в pinned_strategies (%d > %d)", len(p.PinnedStrategies), maxProfileListLen)
	}
	if len(p.PinnedStrategies) > 0 {
		cleanPins := make(map[string]string, len(p.PinnedStrategies))
		for rawHost, rawStrat := range p.PinnedStrategies {
			h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
			if !IsValidDomain(h) {
				return fmt.Errorf("некорректный домен в pinned_strategies: %q", rawHost)
			}
			sid := strings.TrimSpace(rawStrat)
			if !isKnownStrategyID(sid, true) {
				return fmt.Errorf("неизвестная стратегия %q для домена %q", sid, h)
			}
			cleanPins[h] = sid
		}
		p.PinnedStrategies = cleanPins
	}

	if len(p.BlockedYTClusters) > maxProfileListLen {
		return fmt.Errorf("слишком много записей в blocked_yt_clusters (%d > %d)", len(p.BlockedYTClusters), maxProfileListLen)
	}
	if len(p.BlockedYTClusters) > 0 {
		seen := make(map[string]bool, len(p.BlockedYTClusters))
		out := make([]string, 0, len(p.BlockedYTClusters))
		for _, raw := range p.BlockedYTClusters {
			cid := dns.NormalizeYTClusterID(raw)
			if cid == "" {
				return fmt.Errorf("некорректный идентификатор кластера YouTube: %q", raw)
			}
			if !seen[cid] {
				seen[cid] = true
				out = append(out, cid)
			}
		}
		p.BlockedYTClusters = out
	}

	if p.TGBridgePort != 0 && (p.TGBridgePort < 1024 || p.TGBridgePort > 65535) {
		return fmt.Errorf("некорректный порт TGBridgePort: %d", p.TGBridgePort)
	}
	if p.TGBridgeSecret != "" {
		sec := strings.TrimSpace(p.TGBridgeSecret)
		if len(sec) > 256 || strings.ContainsAny(sec, " \t\r\n") {
			return fmt.Errorf("некорректный формат TGBridgeSecret")
		}
		p.TGBridgeSecret = sec
	}
	if w := strings.TrimSpace(p.TGBridgeWorker); w != "" {
		wl := strings.ToLower(strings.TrimSuffix(w, "."))
		if !IsValidDomain(wl) {
			return fmt.Errorf("некорректный хост TGBridgeWorker: %q", w)
		}
		p.TGBridgeWorker = wl
	}

	return nil
}

// SaveProfile atomically and durably writes the profile to disk without following reparse points.
func SaveProfile(path string, p Profile) error {
	saveProfileMu.Lock()
	defer saveProfileMu.Unlock()

	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return winsys.AtomicWriteDurable(path, data, 0o600)
}

// NormalizeExcludeApps sanitizes user-provided executable names for winws2 v1.0.9 --applist.
// Accepts full paths or bare names (e.g. "C:\Steam\steam.exe" or "steam"), strips directories,
// lowercases, ensures a ".exe" suffix, deduplicates, and rejects unsafe characters or flag prefixes.
func NormalizeExcludeApps(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(strings.Trim(entry, `"'`))
		if s == "" {
			continue
		}
		// Extract basename from either Windows or POSIX paths
		if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
			s = s[idx+1:]
		}
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || len(s) > 128 || strings.HasPrefix(s, "-") || strings.ContainsAny(s, ",;: \t\r\n<>|?*@=\"'") {
			continue
		}
		valid := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		if !strings.HasSuffix(s, ".exe") && !strings.Contains(s, ".") {
			s += ".exe"
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// EffectiveQUICDropDomains returns the complete deduplicated list of domains whose QUIC UDP 443
// should be dropped by winws2 AND have "h3" stripped from DNS HTTPS (Type 65) responses.
func EffectiveQUICDropDomains(p Profile) []string {
	seen := make(map[string]bool, 64)
	out := make([]string, 0, 64)
	add := func(d string) {
		norm := strings.ToLower(strings.TrimSpace(d))
		if norm == "" || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, norm)
	}
	for _, d := range baseQUICDropDomains {
		add(d)
	}
	if p.YouTubeQUICDrop {
		for _, d := range []string{"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be"} {
			add(d)
		}
	}
	if p.TwitchUnlockEnabled {
		for _, d := range []string{"usher.ttvnw.net", "gql.twitch.tv"} {
			add(d)
		}
	}
	if p.SpotifyUnlockEnabled() {
		add("spotify.com")
		add("i.scdn.co")
	}
	if p.AIUnlockEnabled {
		for _, d := range aiQUICDropDomains {
			add(d)
		}
	}
	if p.GamesStrategy != "direct_none" {
		// When Roblox requires DPI bypass, force browsers off UDP 443 QUIC onto our Akamai-safe TCP strategy.
		add("roblox.com")
		add("rbxcdn.com")
	}
	for _, d := range p.QUICDropDomains {
		if IsValidDomain(d) {
			add(d)
		}
	}
	return out
}

// EnsureUserLists creates/updates user domain files and Cloudflare IP set inside engineDir/lists.
func EnsureUserLists(engineDir string, p Profile) error {
	listsDir := filepath.Join(engineDir, "lists")
	if err := winsys.CheckNoReparseComponents(listsDir); err != nil {
		return fmt.Errorf("unsafe lists directory %q: %w", listsDir, err)
	}
	if err := os.MkdirAll(listsDir, 0o700); err != nil {
		return err
	}

	writeIfMissing := func(name, content string) error {
		fp := filepath.Join(listsDir, name)
		if _, err := os.Stat(fp); os.IsNotExist(err) {
			return winsys.AtomicWriteDurable(fp, []byte(content), 0o644)
		}
		return nil
	}

	if err := writeIfMissing("ipset-exclude-user.txt", "203.0.113.113/32\n"); err != nil {
		return err
	}
	if err := writeIfMissing("ipset-exclude-coex.txt", "203.0.113.114/32\n"); err != nil {
		return err
	}

	// Official Cloudflare IPv4 + IPv6 prefix list for dedicated CloudflareCDN strategy routing
	if err := winsys.AtomicWriteDurable(filepath.Join(listsDir, "ipset-cloudflare.txt"), []byte(cloudflareIPSet), 0o644); err != nil {
		return err
	}

	// Custom user bypass domains (strictly validated against flag/newline injection)
	var customLines []string
	customLines = append(customLines, "# Kordon user bypass domains")
	for _, d := range p.CustomDomains {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if IsValidDomain(norm) {
			customLines = append(customLines, norm)
		}
	}
	if len(customLines) == 1 {
		customLines = append(customLines, "domain.example.abc")
	}
	if err := winsys.AtomicWriteDurable(filepath.Join(listsDir, "list-general-user.txt"), []byte(strings.Join(customLines, "\n")+"\n"), 0o644); err != nil {
		return err
	}

	// Built-in Russian, local, Steam download CDN, and Epic CDN exclusions so "all_foreign" mode
	// NEVER breaks RU banks, Steam downloads, or Epic Games store covers.
	exclBase := []string{
		"# Kordon automatic RU, Steam & Epic CDN exclusions",
		"ru",
		"su",
		"xn--p1ai",
		"vk.com",
		"userapi.com",
		"vk-cdn.net",
		"yandex.com",
		"yandex.net",
		"yastatic.net",
		"sberbank.com",
		"tinkoff.com",
		"gosuslugi.ru",
		"ozon.com",
		"wildberries.by",
		"local",
		"lan",
		// Steam game download CDNs (Akamai/Fastly/Edgecast reject TCP seqovl and suffer speed drops)
		"steampipe.akamaized.net",
		"steamcontent.com",
		"fastly.steamstatic.com",
		"edgecast.steamstatic.com",
		// Epic Games Store cover & download CDNs
		"cdn1.epicgames.com",
		"cdn2.epicgames.com",
		"static-assets-prod.epicgames.com",
		"download.epicgames.com",
		"download2.epicgames.com",
		"download3.epicgames.com",
		"download4.epicgames.com",
		"epicgames-download1.akamaized.net",
		"fastly-download.epicgames.com",
		"ak.epicgames.com",
		"distro.on.epicgames.com",
		"selective-download-egs.distro.on.epicgames.com",
		// GitHub & Fastly release download CDNs (unblocked in RF; TLS desync/multidisorder degrades Fastly speed by 25-40% and causes 2s stalls)
		"github.com",
		"githubusercontent.com",
		"githubassets.com",
		// Riot Games / Vanguard / Valorant attestation & session servers (never desync TLS)
		"riotgames.com",
		"riotgames.net",
		"riotcdn.net",
		"playvalorant.com",
		"leagueoflegends.com",
		"pvp.net",
		"rgpub.io",
		"rdatasrv.net",
		// BattlEye anti-cheat attestation & CDN (never desync TLS — prevents Query Timeout kicks in PUBG)
		"battleye.com",
		"battleye.b-cdn.net",
		// Spotify image, web static & audio CDNs (Akamai/Fastly — unblocked in RF; TLS desync/seqovl breaks album covers & causes 1s+ spikes)
		"scdn.co",
		"spotifycdn.com",
		"spotifycdn.net",
		"audio-ak-spotify-com.akamaized.net",
		"heads-ak-spotify-com.akamaized.net",
		"heads-fa.spotify.com",
		// Pinterest web & media CDNs (unblocked in RF; served from 10ms local Akamai 2.16.21.x & Fastly edges)
		"pinterest.com",
		"pinimg.com",
		"pinterest.net",
	}
	if p.GamesStrategy == "direct_none" {
		exclBase = append(exclBase,
			"epicgames.com",
			"ol.epicgames.com",
			"epicgames.dev",
			"unrealengine.com",
			"fortnite.com",
			"roblox.com",
			"rbxcdn.com",
			"roblox-poc.global.ssl.fastly.net",
			"pubg.com",
			"playbattlegrounds.com",
			"krafton.com",
		)
	}
	if p.TwitchUnlockEnabled {
		exclBase = append(exclBase,
			"usher.ttvnw.net",
			"gql.twitch.tv",
		)
	}
	ruExclude := strings.Join(exclBase, "\n") + "\n"
	if err := winsys.AtomicWriteDurable(filepath.Join(listsDir, "kordon-ru-exclude.txt"), []byte(ruExclude), 0o644); err != nil {
		return err
	}

	if err := writeIfMissing("kordon-auto.txt", ""); err != nil {
		return err
	}

	var exclDomains []string
	var exclIPs []string
	exclDomains = append(exclDomains, "# Kordon user exclude domains")
	for _, entry := range p.ExcludeDomains {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				exclIPs = append(exclIPs, addr.String()+"/32")
			} else {
				exclIPs = append(exclIPs, addr.String()+"/128")
			}
		} else if pfx, err := netip.ParsePrefix(entry); err == nil {
			pfx = pfx.Masked()
			// Reject /0 and overly broad prefixes (< /8 IPv4, < /32 IPv6) even if manually placed on disk.
			if isSafeExcludePrefix(pfx) {
				exclIPs = append(exclIPs, pfx.String())
			}
		} else if norm := strings.TrimSuffix(strings.ToLower(entry), "."); IsValidDomain(norm) {
			exclDomains = append(exclDomains, norm)
		}
	}
	if len(exclDomains) == 1 {
		exclDomains = append(exclDomains, "domain.example.abc")
	}
	if len(exclIPs) == 0 {
		exclIPs = append(exclIPs, "203.0.113.113/32")
	}
	if err := winsys.AtomicWriteDurable(filepath.Join(listsDir, "list-exclude-user.txt"), []byte(strings.Join(exclDomains, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := winsys.AtomicWriteDurable(filepath.Join(listsDir, "ipset-exclude-user.txt"), []byte(strings.Join(exclIPs, "\n")+"\n"), 0o644); err != nil {
		return err
	}

	return nil
}

func appendTaggedDesync(dst []string, items []string, suffix string) []string {
	for _, s := range items {
		if suffix != "" && strings.HasPrefix(s, "--lua-desync=") {
			dst = append(dst, s+suffix)
		} else {
			dst = append(dst, s)
		}
	}
	return dst
}

// isAkamaiSafeStrategy reports whether strategy ID is empirically verified NOT to trigger
// silent TLS blackholing (~29.5s timeout) or stalls on strict Akamai CDN edges (e.g. *.rbxcdn.com).
func isAkamaiSafeStrategy(id string) bool {
	switch id {
	case "direct_none",
		"fake_tcpseg_md5",
		"fake_clone_autottl":
		return true
	default:
		return false
	}
}

// buildRobloxCDNChain returns up to 3 strictly Akamai-safe non-direct strategies for *.rbxcdn.com
// when GamesStrategy != "direct_none", prioritizing already-synthesized Akamai-safe winners from p
// before falling back to empirically verified Akamai-safe defaults.
func buildRobloxCDNChain(p Profile) []string {
	seen := make(map[string]bool, 3)
	out := make([]string, 0, 3)
	add := func(id string) {
		if id == "" || id == "direct_none" || !isAkamaiSafeStrategy(id) || seen[id] || len(out) >= 3 {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(p.GamesStrategy)
	for _, id := range p.FallbackStrategies[ClassGames] {
		add(id)
	}
	for _, id := range []string{p.GeneralStrategy, p.CloudflareStrategy, p.YouTubeStrategy, p.DiscordStrategy} {
		add(id)
	}
	for _, cls := range []ServiceClass{ClassGeneral, ClassCloudflare, ClassYouTube, ClassDiscord} {
		for _, id := range p.FallbackStrategies[cls] {
			add(id)
		}
	}
	for _, defID := range []string{"fake_tcpseg_md5", "fake_clone_autottl"} {
		add(defID)
	}
	return out
}

// buildSpotifyCoversChain returns up to 3 strictly Akamai-safe non-direct strategies for i.scdn.co,
// prioritizing already-synthesized Akamai-safe winners from p before empirically verified defaults.
func buildSpotifyCoversChain(p Profile) []string {
	seen := make(map[string]bool, 3)
	out := make([]string, 0, 3)
	add := func(id string) {
		if id == "" || id == "direct_none" || !isAkamaiSafeStrategy(id) || seen[id] || len(out) >= 3 {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, id := range []string{p.GeneralStrategy, p.CloudflareStrategy, p.YouTubeStrategy, p.DiscordStrategy, p.GamesStrategy} {
		add(id)
	}
	for _, cls := range []ServiceClass{ClassGeneral, ClassCloudflare, ClassYouTube, ClassDiscord, ClassGames} {
		for _, id := range p.FallbackStrategies[cls] {
			add(id)
		}
	}
	for _, defID := range []string{"fake_clone_autottl", "fake_tcpseg_md5"} {
		add(defID)
	}
	return out
}

func buildStrategyChain(primaryID string, fallbacks []string) []string {
	seen := make(map[string]bool, 3)
	out := make([]string, 0, 3)
	add := func(id string) {
		if id == "" || id == "direct_none" || seen[id] || len(out) >= 3 {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(primaryID)
	for _, fb := range fallbacks {
		add(fb)
	}
	if len(out) == 0 {
		out = append(out, Catalog[0].ID)
	}
	return out
}

func profileUsesPreArgs(p Profile) bool {
	check := func(id string) bool {
		if id == "" || id == "direct_none" {
			return false
		}
		return len(FindStrategy(id).PreArgs) > 0
	}
	if check(p.YouTubeStrategy) || check(p.DiscordStrategy) || check(p.CloudflareStrategy) || check(p.GamesStrategy) || check(p.GeneralStrategy) {
		return true
	}
	for _, fbs := range p.FallbackStrategies {
		for _, id := range fbs {
			if check(id) {
				return true
			}
		}
	}
	for _, id := range p.PinnedStrategies {
		if check(id) {
			return true
		}
	}
	return false
}

func appendClassChain(args []string, classKey, primaryID string, fallbacks []string, useYT, includeHTTP, enableBrain bool) []string {
	if !enableBrain {
		spec := FindStrategy(primaryID)
		if len(spec.PreArgs) > 0 {
			args = append(args, "--payload=empty")
			args = append(args, spec.PreArgs...)
		}
		args = append(args, "--payload=tls_client_hello")
		if useYT {
			args = append(args, spec.YTArgs...)
		} else {
			args = append(args, spec.TLSArgs...)
		}
		if includeHTTP && len(spec.HTTPArgs) > 0 {
			args = append(args, "--payload=http_req")
			args = append(args, spec.HTTPArgs...)
		}
		return args
	}

	chain := buildStrategyChain(primaryID, fallbacks)
	hasPre := false
	for _, stratID := range chain {
		if len(FindStrategy(stratID).PreArgs) > 0 {
			hasPre = true
			break
		}
	}
	circArg := "--lua-desync=kordon_circular:fails=2:retrans=2:window=45:key=" + classKey
	if hasPre {
		circArg += ":haspre=1"
	}
	args = append(args,
		"--payload=all",
		"--lua-desync=kordon_rstdrop",
		circArg,
	)
	for i, stratID := range chain {
		spec := FindStrategy(stratID)
		tag := fmt.Sprintf(":kstrat=%d", i+1)
		if len(spec.PreArgs) > 0 {
			args = append(args, "--payload=empty")
			args = appendTaggedDesync(args, spec.PreArgs, tag+":kpre=1")
		}
		args = append(args, "--payload=tls_client_hello")
		if useYT {
			args = appendTaggedDesync(args, spec.YTArgs, tag)
		} else {
			args = appendTaggedDesync(args, spec.TLSArgs, tag)
		}
		if includeHTTP && len(spec.HTTPArgs) > 0 {
			args = append(args, "--payload=http_req")
			args = appendTaggedDesync(args, spec.HTTPArgs, tag)
		}
	}
	return args
}

// EnsureCoexistIPSet writes validated public VPN server IPs (e.g. from Ambi coexistence.json)
// into lists/ipset-exclude-coex.txt so winws2 never desynchronizes active VPN transports.
// Writes a TEST-NET-3 placeholder when empty so winws2 never fails on an empty/missing file.
func EnsureCoexistIPSet(engineDir string, serverIPs []string) error {
	listsDir := filepath.Join(engineDir, "lists")
	if err := os.MkdirAll(listsDir, 0o755); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(serverIPs))
	lines := make([]string, 0, len(serverIPs)+1)
	lines = append(lines, "# Kordon coexistence VPN server exclusions (auto-managed)")
	for _, raw := range serverIPs {
		ip, ok := coexist.IsValidPublicUnicastIP(raw)
		if !ok {
			continue
		}
		norm := ip.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		if ip.To4() != nil {
			lines = append(lines, norm+"/32")
		} else {
			lines = append(lines, norm+"/128")
		}
	}
	if len(lines) == 1 {
		lines = append(lines, "203.0.113.114/32")
	}
	dst := filepath.Join(listsDir, "ipset-exclude-coex.txt")
	return winsys.AtomicWriteDurable(dst, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// BuildWinwsArgs synthesizes the complete command-line arguments for winws2.exe from a Profile.
// Each service/CDN class (YouTube, Discord TCP+Photos, Cloudflare CDN, Games, General) gets its own
// tailored zapret2 pipeline with optional Anti-RST-Drop + per-host Top-3 circular self-healing.
func BuildWinwsArgs(engineDir string, p Profile) []string {
	return BuildWinwsArgsWithCoexist(engineDir, p, CoexistOptions{})
}

// BuildWinwsArgsWithCoexist builds winws2.exe arguments with optional physical-NIC ifIdx isolation
// and coexistence VPN server IP exclusions.
func BuildWinwsArgsWithCoexist(engineDir string, p Profile, coex CoexistOptions) []string {
	listsDir := filepath.Join(engineDir, "lists")
	luaDir := filepath.Join(engineDir, "lua")

	enableBrain := !p.DisableAntiDropECH
	cfID := p.CloudflareStrategy
	if cfID == "" {
		cfID = p.GeneralStrategy
	}
	gmSpec := FindStrategy(p.GamesStrategy)

	// Determine WinDivert port filters
	wfTCP := "80,443,2053,2083,2087,2096,8443"
	wfUDP := "443,19294-19344,50000-50100"
	if p.DiscordVoiceMode == "zero_ping" {
		wfUDP = "443"
	}
	switch p.GameFilterMode {
	case "smart":
		wfTCP += ",5222,5223,5795-5847,27015-27050"
		wfUDP += ",3478-3479,5060,5062,6250,9000-9100,12000-65000"
	case "all":
		wfTCP += ",1024-65535"
		wfUDP += ",1024-65535"
	}

	args := []string{
		"--wf-priority=0",
		"--wf-tcp-out=" + wfTCP,
		"--wf-udp-out=" + wfUDP,
		"--wf-raw-filter=" + BuildMainWinwsRawFilter(coex.BoundIfIndex),
	}

	// YouTube WS (official zapret2 v1.0.9 wssize_fixer + cold-start wssize_first_retry)
	if p.YouTubeWSMode != "disabled" {
		args = append(args,
			"--wf-tcp-empty=1",
			"--ipcache-hostname=1",
			"--lua-init=@"+filepath.Join(luaDir, "wssize-retry.lua"),
		)
		if p.YouTubeWSMode == "ws-fake" {
			args = append(args, "--blob=gz:0x00000000")
		}
	} else if profileUsesPreArgs(p) {
		// Phase-0 syndata requires --ipcache-hostname=1 to apply to hostlist profiles
		args = append(args, "--ipcache-hostname=1")
	}

	args = append(args,
		"--blob=zero4:0x00000000",
		"--lua-init=@"+filepath.Join(luaDir, "blobs.lua"),
		"--lua-init=@"+filepath.Join(luaDir, "zapret-lib.lua"),
		"--lua-init=@"+filepath.Join(luaDir, "zapret-antidpi.lua"),
		"--lua-init=@"+filepath.Join(luaDir, "quic-upgrade.lua"),
		"--lua-init=@"+filepath.Join(luaDir, "kordon-brain.lua"),
		"--lua-init=zero256=string.rep(string.char(0),256)",
	)

	// Optional native winws2 v1.0.9 per-app exclusions (--applist).
	// Emitted ONLY when ExcludeApps is non-empty so winws2 skips netstat scanning (0% CPU) by default.
	cleanApps := NormalizeExcludeApps(p.ExcludeApps)
	if len(cleanApps) > 0 {
		args = append(args, "--applist=kordon_excl:"+strings.Join(cleanApps, ","))
	}

	// Templates: exclude RU/LAN IP sets & hostlists
	args = append(args,
		"--template=i",
		"--ipset-exclude="+filepath.Join(listsDir, "ipset-exclude.txt"),
		"--ipset-exclude="+filepath.Join(listsDir, "ipset-exclude-user.txt"),
		"--ipset-exclude="+filepath.Join(listsDir, "ipset-exclude-coex.txt"),
		"--new",
		"--template=h",
		"--hostlist-exclude="+filepath.Join(listsDir, "list-exclude.txt"),
		"--hostlist-exclude="+filepath.Join(listsDir, "kordon-ru-exclude.txt"),
		"--hostlist-exclude="+filepath.Join(listsDir, "list-exclude-user.txt"),
		"--import=i",
		"--new",
	)

	// 0. Per-app empty pass-through profiles (highest priority: excluded .exe processes skip all desync!)
	if len(cleanApps) > 0 {
		args = append(args,
			"--name=AppExcludeTCP",
			"--filter-tcp="+wfTCP,
			"--filter-applist=kordon_excl",
			"--new",
			"--name=AppExcludeUDP",
			"--filter-udp="+wfUDP,
			"--filter-applist=kordon_excl",
			"--new",
		)
	}

	// 1. GooglevideoWS (official zapret2 v1.0.9 wssize_fixer:scale=6 + wssize_first_retry + kordon_rstdrop;
	// intentionally skips kordon_circular; excludes redirector.googlevideo.com so it uses YouTubeTCP Top-3 directly).
	if p.YouTubeWSMode != "disabled" {
		args = append(args,
			"--name=GooglevideoWS",
			"--filter-tcp=443",
			"--hostlist-domains=googlevideo.com,c.youtube.com",
			"--hostlist-exclude-domains=redirector.googlevideo.com",
			"--import=i",
			"--payload=all",
		)
		if enableBrain {
			args = append(args, "--lua-desync=kordon_rstdrop")
		}
		args = append(args,
			"--in-range=-s1",
			"--lua-desync=wssize_first_retry",
			"--in-range=x",
			"--lua-desync=wssize_fixer:wsize=1:scale=6",
			"--payload=tls_client_hello",
		)
		switch p.YouTubeWSMode {
		case "ws-fake":
			args = append(args,
				"--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5",
				"--lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
			)
		case "ws-disorder2":
			args = append(args, "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero")
		default: // ws-disorder: combine wssize_fixer with synthesized YouTubeStrategy PreArgs+YTArgs
			ytSpec := FindStrategy(p.YouTubeStrategy)
			if p.YouTubeStrategy != "" && p.YouTubeStrategy != "direct_none" && len(ytSpec.YTArgs) > 0 {
				if len(ytSpec.PreArgs) > 0 {
					args = append(args, "--payload=empty")
					args = append(args, ytSpec.PreArgs...)
					args = append(args, "--payload=tls_client_hello")
				}
				args = append(args, ytSpec.YTArgs...)
			} else {
				args = append(args,
					"--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=8",
					"--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
				)
			}
		}
		args = append(args, "--new")
	}

	// 1b. Per-domain pinned strategies (from Site Doctor "Закрепить только для этого сайта")
	// Placed BEFORE Discord/YouTube/Cloudflare/General so pinned domains ALWAYS get their exact chosen strategy
	// without disturbing any other class.
	if len(p.PinnedStrategies) > 0 {
		byStrat := make(map[string][]string)
		for rawHost, stratID := range p.PinnedStrategies {
			h := NormalizeHostInput(rawHost)
			sid := strings.TrimSpace(stratID)
			if h == "" || !IsValidDomain(h) || sid == "" || !isKnownStrategyID(sid, true) {
				continue
			}
			byStrat[sid] = append(byStrat[sid], h)
		}
		stratIDs := make([]string, 0, len(byStrat))
		for sid := range byStrat {
			stratIDs = append(stratIDs, sid)
		}
		sort.Strings(stratIDs)
		for _, sid := range stratIDs {
			hosts := byStrat[sid]
			sort.Strings(hosts)
			args = append(args,
				"--name=Pinned_"+sid,
				"--filter-tcp=80,443,2053,2083,2087,2096,8443",
				"--hostlist-domains="+strings.Join(hosts, ","),
				"--import=i",
			)
			if sid != "direct_none" {
				spec := FindStrategy(sid)
				if len(spec.PreArgs) > 0 {
					args = append(args, "--payload=empty")
					args = append(args, spec.PreArgs...)
				}
				if enableBrain {
					args = append(args, "--payload=all", "--lua-desync=kordon_rstdrop")
				}
				args = append(args, "--payload=tls_client_hello")
				args = append(args, spec.TLSArgs...)
				if len(spec.HTTPArgs) > 0 {
					args = append(args, "--payload=http_req")
					args = append(args, spec.HTTPArgs...)
				}
			}
			args = append(args, "--new")
		}
	}

	// 2. Discord Voice UDP
	if p.DiscordVoiceMode != "zero_ping" {
		args = append(args,
			"--name=DiscordVoiceUDP",
			"--filter-udp=19294-19344,50000-50100",
			"--import=i",
		)
		if p.DiscordVoiceMode == "boost" {
			args = append(args,
				"--filter-l7=discord,stun,unknown",
				"--out-range=-n4",
				"--payload=discord_ip_discovery,stun",
				"--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6",
				"--lua-desync=fake:blob=quic_google2:repeats=4",
				"--lua-desync=udplen:increment=32:min=1200:max=1300",
				"--out-range=-n4",
				"--payload=unknown",
				"--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=4",
				"--lua-desync=fake:blob=quic_google2:repeats=4",
				"--lua-desync=udplen:increment=32:min=1200:max=1300",
			)
		} else {
			args = append(args,
				"--filter-l7=discord,stun",
				"--out-range=-n4",
				"--payload=discord_ip_discovery,stun",
				"--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6",
			)
		}
		args = append(args, "--new")
	}

	// 3. Discord TCP + Gateway + Media + Photos + File Uploads (before CloudflareCDN so Discord gets its own profile!)
	args = append(args,
		"--name=DiscordTCPAndPhotos",
		"--filter-tcp=443,2053,2083,2087,2096,8443",
		"--hostlist-domains=discord.com,discord.gg,discordapp.com,discordapp.net,discord.media,discord.co,discordcdn.com,discordstatus.com,discord-attachments-uploads-prd.storage.googleapis.com,attachments.discordapp.net",
		"--import=i",
	)
	args = appendClassChain(args, "discord", p.DiscordStrategy, p.FallbackStrategies[ClassDiscord], false, false, enableBrain)
	args = append(args, "--new")

	// 4. YouTube & GoogleVideo TCP
	args = append(args,
		"--name=YouTubeTCP",
		"--filter-tcp=443",
		"--hostlist="+filepath.Join(listsDir, "list-google.txt"),
		"--import=i",
	)
	args = appendClassChain(args, "youtube", p.YouTubeStrategy, p.FallbackStrategies[ClassYouTube], true, false, enableBrain)
	args = append(args, "--new")

	// 5a. Roblox CDN TCP (Akamai-safe guard: strict Akamai edges on *.rbxcdn.com silently drop
	// seqovl / fakedsplit / fakeddisorder / syndata / high-repeat fake_seqack and stall 2.3s on fake_ts_up).
	if p.GamesStrategy != "direct_none" {
		rbxChain := buildRobloxCDNChain(p)
		args = append(args,
			"--name=RobloxCDN",
			"--filter-tcp=80,443,8443",
			"--hostlist-domains=rbxcdn.com",
			"--import=h",
		)
		args = appendClassChain(args, "robloxcdn", rbxChain[0], rbxChain[1:], false, true, enableBrain)
		args = append(args, "--new")
	}

	// 5a2. Spotify Album/Track Covers CDN (i.scdn.co is TSPU SNI-blocked on Akamai & Fastly while
	// all other *.scdn.co audio/mix hosts remain excluded in kordon-ru-exclude.txt; uses --import=i
	// and strictly Akamai-safe strategies because seqovl/fakedsplit fail on Akamai 2.16.x edges).
	if p.SpotifyUnlockEnabled() {
		spChain := buildSpotifyCoversChain(p)
		args = append(args,
			"--name=SpotifyCoversCDN",
			"--filter-tcp=443,8443",
			"--hostlist-domains=i.scdn.co",
			"--import=i",
		)
		args = appendClassChain(args, "spotifycdn", spChain[0], spChain[1:], false, false, enableBrain)
		args = append(args, "--new")
	}

	// 5b. Games Signaling TCP
	if p.GamesStrategy != "direct_none" && len(gmSpec.TLSArgs) > 0 {
		args = append(args,
			"--name=GamesSignalingTCP",
			"--filter-tcp=80,443,5222,5223,8443",
			"--hostlist-domains=epicgames.com,ol.epicgames.com,epicgames.dev,unrealengine.com,fortnite.com,steamcommunity.com,roblox.com",
			"--import=h",
			"--hostlist-exclude-domains=cdn1.epicgames.com,cdn2.epicgames.com,static-assets-prod.epicgames.com,download.epicgames.com,ak.epicgames.com,distro.on.epicgames.com,store.epicgames.com,www.epicgames.com",
		)
		args = appendClassChain(args, "games", p.GamesStrategy, p.FallbackStrategies[ClassGames], false, false, enableBrain)
		args = append(args, "--new")
	}

	// 5b. Meta / Instagram, Discord, X, VidIQ, AI & optional YouTube/Twitch QUIC -> TCP instant fallback
	quicDropDomains := strings.Join(EffectiveQUICDropDomains(p), ",")
	args = append(args,
		"--name=MetaAndAIQUICFallback",
		"--filter-udp=443",
		"--hostlist-domains="+quicDropDomains,
		"--import=i",
		"--payload=quic_initial",
		"--lua-desync=drop",
		"--new",
	)

	// 6. Domain QUIC (HTTP/3 UDP 443)
	args = append(args,
		"--name=DomainQUIC",
		"--filter-udp=443",
	)
	switch p.CoverageMode {
	case "lists_only":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
		)
	case "autohostlist":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
			"--hostlist-auto="+filepath.Join(listsDir, "kordon-auto.txt"),
			"--hostlist-auto-fail-threshold=2",
			"--hostlist-auto-fail-time=60",
		)
	default:
	}
	args = append(args,
		"--import=h",
		"--payload=quic_initial",
		"--lua-desync=fake:blob=quic_google2:repeats=4:ip_id=zero",
		"--lua-desync=fake:blob=quic_google3:repeats=1:ip_id=zero",
		"--lua-desync=quic_upgrade",
		"--lua-desync=udplen:increment=32:min=1200:max=1300",
		"--new",
	)

	// 6b. Cloudflare CDN dedicated class (16KB TSPU zone, isolated from Instagram/Hetzner/Fastly!)
	args = append(args,
		"--name=CloudflareCDN",
		"--filter-tcp=80,443,2053,2083,2087,2096,8443",
		"--ipset="+filepath.Join(listsDir, "ipset-cloudflare.txt"),
	)
	switch p.CoverageMode {
	case "lists_only":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
		)
	case "autohostlist":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
			"--hostlist-auto="+filepath.Join(listsDir, "kordon-auto.txt"),
			"--hostlist-auto-fail-threshold=2",
			"--hostlist-auto-fail-time=60",
		)
	default:
	}
	args = append(args, "--import=h")
	args = appendClassChain(args, "cloudflare", cfID, p.FallbackStrategies[ClassCloudflare], false, true, enableBrain)
	args = append(args, "--new")

	// 7. General Domain TLS & HTTP (Instagram, X, Hetzner/wintun 16KB, ANY new blocked site)
	args = append(args,
		"--name=GeneralDomainTLS",
		"--filter-tcp=80,443,8443",
	)
	switch p.CoverageMode {
	case "lists_only":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
		)
	case "autohostlist":
		args = append(args,
			"--hostlist="+filepath.Join(listsDir, "list-general.txt"),
			"--hostlist="+filepath.Join(listsDir, "list-general-user.txt"),
			"--hostlist-auto="+filepath.Join(listsDir, "kordon-auto.txt"),
			"--hostlist-auto-fail-threshold=2",
			"--hostlist-auto-fail-time=60",
		)
	default:
	}
	args = append(args, "--import=h")
	args = appendClassChain(args, "general", p.GeneralStrategy, p.FallbackStrategies[ClassGeneral], false, true, enableBrain)
	args = append(args, "--new")

	// 8. Legacy GameFilter UDP in winws2 (only used when user explicitly picks "smart" or "all")
	if p.GameFilterMode == "smart" || p.GameFilterMode == "all" {
		udpRange := "3478-3479,5060,5062,6250,9000-9100,12000-65000"
		if p.GameFilterMode == "all" {
			udpRange = "1024-65535"
		}
		args = append(args,
			"--name=GameFilterUDP",
			"--filter-udp="+udpRange,
			"--import=i",
			"--out-range=-n2",
			"--payload=all",
			"--lua-desync=fake:blob=ACTIVE_GAME:repeats=3:payload=all",
		)
	}

	return args
}

// BuildProbeWinwsArgs generates the ephemeral winws2.exe argument vector that evaluates ALL catalog
// strategies simultaneously using source-port multiplexing in [ProbePortBase..ProbePortMax].
// Returns (args, slotMap) where "direct_none" is always slot 0 and non-direct strategies are 1..N.
func BuildProbeWinwsArgs(engineDir string, catalog []StrategySpec) ([]string, map[string]int) {
	return BuildProbeWinwsArgsWithIfIndex(engineDir, catalog, 0)
}

// BuildProbeWinwsArgsWithIfIndex builds parallel probe winws2.exe args scoped to boundIfIdx when > 0.
func BuildProbeWinwsArgsWithIfIndex(engineDir string, catalog []StrategySpec, boundIfIdx uint32) ([]string, map[string]int) {
	luaDir := filepath.Join(engineDir, "lua")
	slotMap := make(map[string]int, len(catalog))

	args := []string{
		"--wf-priority=100",
		"--wf-dup-check=0",
		"--wf-tcp-out=80,443,2053,2083,2087,2096,8443",
		"--wf-raw-filter=" + BuildProbeWinwsRawFilter(boundIfIdx),
		"--blob=zero4:0x00000000",
		"--lua-init=@" + filepath.Join(luaDir, "blobs.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "zapret-lib.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "zapret-antidpi.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "kordon-brain.lua"),
		"--lua-init=zero256=string.rep(string.char(0),256)",
		"--name=KordonProbeMatrix",
		"--filter-tcp=80,443,2053,2083,2087,2096,8443",
	}
	coexPath := filepath.Join(engineDir, "lists", "ipset-exclude-coex.txt")
	if info, err := os.Stat(coexPath); err == nil && !info.IsDir() {
		args = append(args, "--ipset-exclude="+coexPath)
	}
	args = append(args,
		"--payload=all",
		"--lua-desync=kordon_rstdrop",
		fmt.Sprintf("--lua-desync=kordon_probe_dispatch:base=%d:stride=%d", ProbePortBase, ProbePortStride),
		"--payload=tls_client_hello",
	)

	nextSlot := 1
	for _, spec := range catalog {
		if spec.ID == "direct_none" {
			slotMap[spec.ID] = 0
			continue
		}
		if ProbePortBase+(nextSlot*ProbePortStride)+ProbePortStride-1 > ProbePortMax {
			break
		}
		slot := nextSlot
		nextSlot++
		slotMap[spec.ID] = slot
		if len(spec.PreArgs) > 0 {
			args = append(args, "--payload=empty")
			args = appendTaggedDesync(args, spec.PreArgs, fmt.Sprintf(":slot=%d:kpre=1", slot))
			args = append(args, "--payload=tls_client_hello")
		}
		args = appendTaggedDesync(args, spec.TLSArgs, fmt.Sprintf(":slot=%d:yt=0", slot))
		args = appendTaggedDesync(args, spec.YTArgs, fmt.Sprintf(":slot=%d:yt=1", slot))
	}

	return args, slotMap
}
