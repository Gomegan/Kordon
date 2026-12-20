package l3engine

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CurrentSynthVersion is bumped whenever health checks, ranking logic, or core strategy selection
// meaningfully changes so saved profiles created by older versions automatically re-synthesize once.
const CurrentSynthVersion = 6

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
	// Twitch web/JS/thumbnails (Fastly & CloudFront UDP 443 routinely blackhole in RF, stalling page loads)
	"twitch.tv", "twitchcdn.net", "jtvnw.net",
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
	GameFilterMode      string   `json:"game_filter_mode"`           // "handshake" (default: Kordon 0ms dynamic cutoff), "off", "smart", "all"
	CoverageMode        string   `json:"coverage_mode"`              // "all_foreign" (default, no manual lists!), "autohostlist", "lists_only"
	CustomDomains       []string `json:"custom_domains"`             // extra user-added blocked domains
	ExcludeDomains      []string `json:"exclude_domains"`            // extra user-excluded domains
	QUICDropDomains     []string `json:"quic_drop_domains,omitempty"` // extra domains forced from QUIC UDP 443 to TCP 443

	WatchdogEnabled     bool      `json:"watchdog_enabled"`
	AntiCheatAuto       bool      `json:"anticheat_auto"`
	SynthOnStartup      bool      `json:"synth_on_startup"`
	AIUnlockEnabled         bool      `json:"ai_unlock_enabled"`
	TwitchUnlockEnabled     bool      `json:"twitch_unlock_enabled"`
	DisableAntiDropECH      bool      `json:"disable_anti_drop_ech,omitempty"`      // opt-out: spoofed RST drop + circular + DNS ECH/H3 strip enabled by default
	DisableNoDriverFallback bool      `json:"disable_nodriver_fallback,omitempty"` // opt-out: zero-driver TCP-split browser proxy during FACEIT/Vanguard anti-cheat pause
	SynthVersion            int       `json:"synth_version,omitempty"`
	LastSynthesized     time.Time `json:"last_synthesized,omitempty"`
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
			ClassYouTube:    {"fake_sochi_disorder", "fake_clone_autottl", "fake_ts_sferum"},
			ClassDiscord:    {"fake_ts_up", "fake_clone_md5", "fake_sochi_disorder"},
			ClassCloudflare: {"fake_clone_autottl", "fake_ts_sferum", "fakeddisorder_ts"},
			ClassGeneral:    {"fake_ts_up", "fake_clone_autottl", "fake_sochi_disorder"},
		},
		YouTubeWSMode:       "ws-disorder",
		DiscordVoiceMode:    "zero_ping",
		GameFilterMode:      "handshake",
		CoverageMode:        "all_foreign",
		WatchdogEnabled:     true,
		AntiCheatAuto:       true,
		SynthOnStartup:      true,
		AIUnlockEnabled:     true,
		TwitchUnlockEnabled: true,
	}
}

// LoadProfile reads a saved profile or returns DefaultProfile.
func LoadProfile(path string) Profile {
	def := DefaultProfile()
	raw, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		return def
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
	if p.YouTubeWSMode == "" {
		p.YouTubeWSMode = "ws-disorder"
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
	return p
}

// SaveProfile atomically writes the profile to disk.
func SaveProfile(path string, p Profile) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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
	if p.AIUnlockEnabled {
		for _, d := range aiQUICDropDomains {
			add(d)
		}
	}
	for _, d := range p.QUICDropDomains {
		add(d)
	}
	return out
}

// EnsureUserLists creates/updates user domain files and Cloudflare IP set inside engineDir/lists.
func EnsureUserLists(engineDir string, p Profile) error {
	listsDir := filepath.Join(engineDir, "lists")
	if err := os.MkdirAll(listsDir, 0o755); err != nil {
		return err
	}

	writeIfMissing := func(name, content string) error {
		fp := filepath.Join(listsDir, name)
		if _, err := os.Stat(fp); os.IsNotExist(err) {
			return os.WriteFile(fp, []byte(content), 0o644)
		}
		return nil
	}

	if err := writeIfMissing("ipset-exclude-user.txt", "203.0.113.113/32\n"); err != nil {
		return err
	}

	// Official Cloudflare IPv4 + IPv6 prefix list for dedicated CloudflareCDN strategy routing
	if err := os.WriteFile(filepath.Join(listsDir, "ipset-cloudflare.txt"), []byte(cloudflareIPSet), 0o644); err != nil {
		return err
	}

	// Custom user bypass domains
	var customLines []string
	customLines = append(customLines, "# Kordon user bypass domains")
	if len(p.CustomDomains) == 0 {
		customLines = append(customLines, "domain.example.abc")
	} else {
		for _, d := range p.CustomDomains {
			if d = strings.TrimSpace(d); d != "" {
				customLines = append(customLines, d)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(listsDir, "list-general-user.txt"), []byte(strings.Join(customLines, "\n")+"\n"), 0o644); err != nil {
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
	}
	if p.GamesStrategy == "direct_none" {
		exclBase = append(exclBase,
			"epicgames.com",
			"ol.epicgames.com",
			"epicgames.dev",
			"unrealengine.com",
			"fortnite.com",
		)
	}
	if p.TwitchUnlockEnabled {
		exclBase = append(exclBase,
			"usher.ttvnw.net",
			"gql.twitch.tv",
		)
	}
	ruExclude := strings.Join(exclBase, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(listsDir, "kordon-ru-exclude.txt"), []byte(ruExclude), 0o644); err != nil {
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
		if net.ParseIP(entry) != nil {
			exclIPs = append(exclIPs, entry+"/32")
		} else if _, _, err := net.ParseCIDR(entry); err == nil {
			exclIPs = append(exclIPs, entry)
		} else {
			exclDomains = append(exclDomains, entry)
		}
	}
	if len(exclDomains) == 1 {
		exclDomains = append(exclDomains, "domain.example.abc")
	}
	if len(exclIPs) == 0 {
		exclIPs = append(exclIPs, "203.0.113.113/32")
	}
	if err := os.WriteFile(filepath.Join(listsDir, "list-exclude-user.txt"), []byte(strings.Join(exclDomains, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(listsDir, "ipset-exclude-user.txt"), []byte(strings.Join(exclIPs, "\n")+"\n"), 0o644); err != nil {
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

func appendClassChain(args []string, classKey, primaryID string, fallbacks []string, useYT, includeHTTP, enableBrain bool) []string {
	if !enableBrain {
		spec := FindStrategy(primaryID)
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
	args = append(args,
		"--payload=all",
		"--lua-desync=kordon_rstdrop",
		"--lua-desync=kordon_circular:fails=2:retrans=2:window=45:key="+classKey,
	)
	for i, stratID := range chain {
		spec := FindStrategy(stratID)
		tag := fmt.Sprintf(":kstrat=%d", i+1)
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

// BuildWinwsArgs synthesizes the complete command-line arguments for winws2.exe from a Profile.
// Each service/CDN class (YouTube, Discord TCP+Photos, Cloudflare CDN, Games, General) gets its own
// tailored zapret2 pipeline with optional Anti-RST-Drop + per-host Top-3 circular self-healing.
func BuildWinwsArgs(engineDir string, p Profile) []string {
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
		"--wf-raw-filter=" + MainWinwsRawFilter,
	}

	// YouTube WS (wssize) global flags
	if p.YouTubeWSMode != "disabled" {
		args = append(args,
			"--wf-tcp-empty=1",
			"--ipcache-hostname=1",
			"--lua-init=@"+filepath.Join(luaDir, "wssize-compensate.lua"),
			"--lua-init=@"+filepath.Join(luaDir, "wssize-retry.lua"),
		)
		if p.YouTubeWSMode == "ws-fake" {
			args = append(args, "--blob=gz:0x00000000")
		}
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

	// Templates: exclude RU/LAN IP sets & hostlists
	args = append(args,
		"--template=i",
		"--ipset-exclude="+filepath.Join(listsDir, "ipset-exclude.txt"),
		"--ipset-exclude="+filepath.Join(listsDir, "ipset-exclude-user.txt"),
		"--new",
		"--template=h",
		"--hostlist-exclude="+filepath.Join(listsDir, "list-exclude.txt"),
		"--hostlist-exclude="+filepath.Join(listsDir, "kordon-ru-exclude.txt"),
		"--hostlist-exclude="+filepath.Join(listsDir, "list-exclude-user.txt"),
		"--import=i",
		"--new",
	)

	// 1. GooglevideoWS (intentionally excludes kordon_rstdrop/kordon_circular so wssize_first_retry is untouched!)
	if p.YouTubeWSMode != "disabled" {
		args = append(args,
			"--name=GooglevideoWS",
			"--filter-tcp=443",
			"--hostlist-domains=googlevideo.com",
			"--payload=all",
			"--in-range=-s1",
			"--lua-desync=wssize_first_retry",
			"--lua-desync=wssize_compensate",
			"--in-range=x",
			"--lua-desync=wssize:wsize=1:scale=1",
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
		default: // ws-disorder
			args = append(args, "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero")
		}
		args = append(args, "--new")
	}

	// 2. Discord Voice UDP
	if p.DiscordVoiceMode != "zero_ping" {
		args = append(args,
			"--name=DiscordVoiceUDP",
			"--filter-udp=19294-19344,50000-50100",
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
	)
	args = appendClassChain(args, "discord", p.DiscordStrategy, p.FallbackStrategies[ClassDiscord], false, false, enableBrain)
	args = append(args, "--new")

	// 4. YouTube & GoogleVideo TCP
	args = append(args,
		"--name=YouTubeTCP",
		"--filter-tcp=443",
		"--hostlist="+filepath.Join(listsDir, "list-google.txt"),
	)
	args = appendClassChain(args, "youtube", p.YouTubeStrategy, p.FallbackStrategies[ClassYouTube], true, false, enableBrain)
	args = append(args, "--new")

	// 5. Games Signaling TCP
	if p.GamesStrategy != "direct_none" && len(gmSpec.TLSArgs) > 0 {
		args = append(args,
			"--name=GamesSignalingTCP",
			"--filter-tcp=80,443,5222,5223,8443",
			"--hostlist-domains=epicgames.com,ol.epicgames.com,epicgames.dev,unrealengine.com,fortnite.com,easyanticheat.net,steampowered.com,steamcommunity.com,steamstatic.com,roblox.com,rbxcdn.com",
			"--hostlist-exclude-domains=cdn1.epicgames.com,cdn2.epicgames.com,static-assets-prod.epicgames.com,download.epicgames.com",
			"--payload=tls_client_hello",
		)
		args = append(args, gmSpec.TLSArgs...)
		args = append(args, "--new")
	}

	// 5b. Meta / Instagram, Discord, X, VidIQ, AI & optional YouTube/Twitch QUIC -> TCP instant fallback
	quicDropDomains := strings.Join(EffectiveQUICDropDomains(p), ",")
	args = append(args,
		"--name=MetaAndAIQUICFallback",
		"--filter-udp=443",
		"--hostlist-domains="+quicDropDomains,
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
	luaDir := filepath.Join(engineDir, "lua")
	slotMap := make(map[string]int, len(catalog))

	args := []string{
		"--wf-priority=100",
		"--wf-dup-check=0",
		"--wf-tcp-out=80,443,2053,2083,2087,2096,8443",
		"--wf-raw-filter=" + ProbeWinwsRawFilter,
		"--blob=zero4:0x00000000",
		"--lua-init=@" + filepath.Join(luaDir, "blobs.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "zapret-lib.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "zapret-antidpi.lua"),
		"--lua-init=@" + filepath.Join(luaDir, "kordon-brain.lua"),
		"--lua-init=zero256=string.rep(string.char(0),256)",
		"--name=KordonProbeMatrix",
		"--filter-tcp=80,443,2053,2083,2087,2096,8443",
		"--payload=all",
		"--lua-desync=kordon_rstdrop",
		fmt.Sprintf("--lua-desync=kordon_probe_dispatch:base=%d:stride=%d", ProbePortBase, ProbePortStride),
		"--payload=tls_client_hello",
	}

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
		args = appendTaggedDesync(args, spec.TLSArgs, fmt.Sprintf(":slot=%d:yt=0", slot))
		args = appendTaggedDesync(args, spec.YTArgs, fmt.Sprintf(":slot=%d:yt=1", slot))
	}

	return args, slotMap
}
