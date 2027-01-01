package l3engine

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"kordon/internal/dns"
	"kordon/internal/gamefilter"
)

func TestBuildWinwsArgsSynthesizesIndependentServiceProfiles(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	p.YouTubeStrategy = "fake_seqack_disorder"
	p.DiscordStrategy = "fake_ts_sferum"
	p.GamesStrategy = "seqovl_clean"
	p.GeneralStrategy = "hostfakesplit_ts"
	p.YouTubeWSMode = "ws-disorder"
	p.DiscordVoiceMode = "boost"
	p.GameFilterMode = "smart"

	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists failed: %v", err)
	}

	args := BuildWinwsArgs(dir, p)
	joined := strings.Join(args, " ")

	mustContain := []string{
		"--name=GooglevideoWS",
		"--name=DiscordVoiceUDP",
		"--name=DiscordTCPAndPhotos",
		"discordapp.net",
		"discord.media",
		"--name=YouTubeTCP",
		"--name=GamesSignalingTCP",
		"epicgames.com",
		"--name=GeneralDomainTLS",
		"--name=GameFilterUDP",
		"udplen:increment=32:min=1200:max=1300",
		"hostfakesplit:host=www.google.com",
		"seqovl=568:seqovl_pattern=tls_4pda",
	}
	for _, m := range mustContain {
		if !strings.Contains(joined, m) {
			t.Errorf("synthesized winws2 args missing expected token %q", m)
		}
	}

	// Verify profile persistence round-trip
	profPath := filepath.Join(dir, "profile.json")
	if err := SaveProfile(profPath, p); err != nil {
		t.Fatalf("SaveProfile failed: %v", err)
	}
	loaded := LoadProfile(profPath)
	if loaded.DiscordStrategy != "fake_ts_sferum" || loaded.GeneralStrategy != "hostfakesplit_ts" {
		t.Fatalf("profile reload mismatch: %+v", loaded)
	}

	// Verify all_foreign includes automatic RU exclusion and autohostlist enables --hostlist-auto
	if !strings.Contains(joined, "kordon-ru-exclude.txt") {
		t.Errorf("expected kordon-ru-exclude.txt in args")
	}
	p.CoverageMode = "autohostlist"
	autoJoined := strings.Join(BuildWinwsArgs(dir, p), " ")
	if !strings.Contains(autoJoined, "--hostlist-auto=") {
		t.Errorf("expected --hostlist-auto in autohostlist mode")
	}
}

func TestPickWinnerPrefersHigherPassThenLowerLatency(t *testing.T) {
	scores := []ClassScore{
		{StrategyID: "s1", Passed: 2, Total: 3, AvgLatencyMs: 50},
		{StrategyID: "s2", Passed: 3, Total: 3, AvgLatencyMs: 220},
		{StrategyID: "s3", Passed: 3, Total: 3, AvgLatencyMs: 95},
	}
	if got := pickWinner(scores, "s1"); got != "s3" {
		t.Fatalf("expected s3 (3/3 @ 95ms), got %s", got)
	}
}

func TestDefaultProfileZeroGameUDPInterferenceAndAI16KBProtection(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	if p.GameFilterMode != "handshake" {
		t.Fatalf("expected default GameFilterMode=handshake (Kordon 0ms dynamic GameFilter), got %q", p.GameFilterMode)
	}
	if p.DiscordVoiceMode != "zero_ping" {
		t.Fatalf("expected default DiscordVoiceMode=zero_ping (0ms kernel cutoff), got %q", p.DiscordVoiceMode)
	}
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists failed: %v", err)
	}

	args := BuildWinwsArgs(dir, p)
	joined := strings.Join(args, " ")

	// Default "handshake" profile must NEVER route game UDP ports through winws2.exe
	// (Kordon's dedicated Handshake-Only Dynamic GameFilter handles them with 0ms kernel cutoff!)
	forbidden := []string{"12000-65000", "9000-9100", "--name=GameFilterUDP"}
	for _, tok := range forbidden {
		if strings.Contains(joined, tok) {
			t.Errorf("default handshake profile unexpectedly intercepts game UDP in winws2 via %q", tok)
		}
	}

	// Gemini backend domains must be in MetaAndAIQUICFallback for instant TCP fallback
	for _, tok := range []string{"geminiweb-pa.clients6.google.com", "robinfrontend-pa.googleapis.com"} {
		if !strings.Contains(joined, tok) {
			t.Errorf("expected %q in MetaAndAIQUICFallback", tok)
		}
	}

	// AI domains must NOT be in kordon-ru-exclude.txt so GeneralDomainTLS protects Azure SNI-proxy against 16KB TSPU drops
	exclBytes, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	excl := string(exclBytes)
	for _, aiDom := range []string{"gemini.google.com", "claude.ai", "chatgpt.com"} {
		if strings.Contains(excl, aiDom) {
			t.Errorf("AI domain %q must not be excluded from GeneralDomainTLS 16KB protection", aiDom)
		}
	}
}

func TestLimitedTailBufferCapsMemory(t *testing.T) {
	b := &limitedTailBuffer{maxBytes: 16}
	_, _ = b.Write([]byte("0123456789"))
	_, _ = b.Write([]byte("abcdefghij"))
	got := b.String()
	if got != "456789abcdefghij" {
		t.Fatalf("expected tail '456789abcdefghij', got %q", got)
	}
	_, _ = b.Write([]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
	if got := b.String(); got != "KLMNOPQRSTUVWXYZ" {
		t.Fatalf("expected capped tail 'KLMNOPQRSTUVWXYZ', got %q", got)
	}
}

func TestStage2AutoTTLFakedSplitQUICUpgradeAndYTQuicDrop(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	p.YouTubeStrategy = "fake_autottl_disorder"
	p.DiscordStrategy = "fakedsplit_clean"
	p.GeneralStrategy = "fake_autottl_disorder"
	p.YouTubeQUICDrop = true

	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	joined := strings.Join(BuildWinwsArgs(dir, p), " ")

	mustContain := []string{
		"quic-upgrade.lua",
		"--lua-desync=quic_upgrade",
		"ip_autottl=-2,1-20",
		"fakedsplit:pos=1,sld+1,midsld+1:tcp_ts=-600000:ip6_hopbyhop:nofake4:ip_id=zero:repeats=5",
		"googlevideo.com",
		"youtube.com,ytimg.com,youtu.be",
	}
	for _, tok := range mustContain {
		if !strings.Contains(joined, tok) {
			t.Errorf("Stage 2 args missing expected token %q", tok)
		}
	}
	// DiscordVoiceUDP in boost mode must NEVER use --out-range=a (which floods ongoing STUN voice pings with fakes/udplen!)
	pBoost := p
	pBoost.DiscordVoiceMode = "boost"
	boostJoined := strings.Join(BuildWinwsArgs(dir, pBoost), " ")
	if !strings.Contains(boostJoined, "--name=DiscordVoiceUDP") || strings.Contains(boostJoined, "--out-range=a") {
		t.Errorf("boost DiscordVoiceUDP must be present and must not contain --out-range=a")
	}
	// Twitch 1080p/2K unlock must add usher/gql to QUIC fallback
	if !strings.Contains(joined, "usher.ttvnw.net,gql.twitch.tv") {
		t.Errorf("expected usher.ttvnw.net,gql.twitch.tv in MetaAndAIQUICFallback")
	}
	// Zero-Ping Discord mode must omit Discord Voice ports from winws2
	p.DiscordVoiceMode = "zero_ping"
	zpJoined := strings.Join(BuildWinwsArgs(dir, p), " ")
	if strings.Contains(zpJoined, "--name=DiscordVoiceUDP") || strings.Contains(zpJoined, "50000-50100") {
		t.Errorf("zero_ping Discord mode must NOT route Discord Voice UDP through winws2")
	}
}

func TestNormalizeHostInputAndISPProfileStore(t *testing.T) {
	cases := map[string]string{
		"twitch.tv":                          "twitch.tv",
		"https://RUTRACKER.ORG/forum/123":    "rutracker.org",
		"http://Example.com:8443/path?a=1":   "example.com",
		"  gemini.google.com.  ":             "gemini.google.com",
		"not a host":                         "",
		"localhost":                          "",
	}
	for in, want := range cases {
		if got := NormalizeHostInput(in); got != want {
			t.Errorf("NormalizeHostInput(%q) = %q, want %q", in, got, want)
		}
	}

	dir := t.TempDir()
	storePath := filepath.Join(dir, "isp-profiles.json")
	st := NewISPProfileStore(storePath)
	sig := NetworkSignature{InterfaceName: "Ethernet", LocalIP: "192.168.1.5", Subnet: "192.168.1.0/24", Key: "Ethernet|192.168.1.0/24"}
	p := DefaultProfile()
	p.YouTubeStrategy = "fake_autottl_disorder"
	p.DiscordStrategy = "fakedsplit_clean"
	if err := st.Save(sig, p); err != nil {
		t.Fatalf("ISPProfileStore.Save: %v", err)
	}

	reloaded := NewISPProfileStore(storePath)
	ent, ok := reloaded.Lookup(sig.Key)
	if !ok {
		t.Fatalf("expected cached ISP entry for %q", sig.Key)
	}
	if ent.YouTubeStrategy != "fake_autottl_disorder" || ent.DiscordStrategy != "fakedsplit_clean" {
		t.Fatalf("ISP entry mismatch: %+v", ent)
	}
}

func TestDiscord32KHealthTargetAndFakePreference(t *testing.T) {
	found := false
	for _, tgt := range DefaultHealthTargets {
		if tgt.Host == "discord.com" && tgt.Path == "/app" && tgt.Check32K {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected DefaultHealthTargets to contain discord.com/app with Check32K=true")
	}

	// Tie on Passed for ClassDiscord: prefer fake strategy over fake-less seqovl_clean
	tieScores := []ClassScore{
		{StrategyID: "seqovl_clean", Passed: 8, Total: 8, AvgLatencyMs: 90},
		{StrategyID: "fake_ts_up", Passed: 8, Total: 8, AvgLatencyMs: 135},
	}
	if got := pickWinnerForClass(ClassDiscord, tieScores, "seqovl_clean"); got != "fake_ts_up" {
		t.Fatalf("expected fake_ts_up on Discord tie, got %s", got)
	}
	// Reverse order must produce the same result
	revTieScores := []ClassScore{
		{StrategyID: "fake_ts_up", Passed: 8, Total: 8, AvgLatencyMs: 135},
		{StrategyID: "seqovl_clean", Passed: 8, Total: 8, AvgLatencyMs: 90},
	}
	if got := pickWinnerForClass(ClassDiscord, revTieScores, "seqovl_clean"); got != "fake_ts_up" {
		t.Fatalf("expected fake_ts_up on reversed Discord tie, got %s", got)
	}

	// Strictly higher Passed still wins even for seqovl_clean
	higherPassScores := []ClassScore{
		{StrategyID: "fake_ts_up", Passed: 6, Total: 8, AvgLatencyMs: 135},
		{StrategyID: "seqovl_clean", Passed: 8, Total: 8, AvgLatencyMs: 90},
	}
	if got := pickWinnerForClass(ClassDiscord, higherPassScores, "fake_ts_up"); got != "seqovl_clean" {
		t.Fatalf("expected seqovl_clean when Passed is strictly higher (8/8 vs 6/8), got %s", got)
	}

	// Non-Discord/non-YouTube class (ClassGeneral) still prefers lowest latency on ties
	if got := pickWinnerForClass(ClassGeneral, tieScores, "fake_ts_up"); got != "seqovl_clean" {
		t.Fatalf("expected seqovl_clean (lowest latency) on ClassGeneral tie, got %s", got)
	}
}

func TestSeamlessProfileChangeDetection(t *testing.T) {
	base := DefaultProfile()
	activeOpts := gameFilterOptionsForProfile(base)

	// Adding an excluded domain (e.g. Telegram proxy host) must restart winws2 ONLY, never GameFilter/ECMP.
	withExcl := base
	withExcl.ExcludeDomains = append([]string(nil), base.ExcludeDomains...)
	withExcl.ExcludeDomains = append(withExcl.ExcludeDomains, "top.fastprx.top")
	if !winwsProfileChanged(base, withExcl) {
		t.Errorf("expected winwsProfileChanged=true when ExcludeDomains changes")
	}
	if gameFilterSyncNeeded(activeOpts, true, withExcl) {
		t.Errorf("expected gameFilterSyncNeeded=false when only ExcludeDomains changes")
	}

	// Changing DiscordStrategy / AIUnlockEnabled / TwitchUnlockEnabled / SpotifyUnlockDisabled must NOT restart GameFilter/ECMP.
	for name, mutate := range map[string]func(*Profile){
		"DiscordStrategy":       func(p *Profile) { p.DiscordStrategy = "fake_sochi_disorder" },
		"AIUnlockEnabled":       func(p *Profile) { p.AIUnlockEnabled = !p.AIUnlockEnabled },
		"TwitchUnlockEnabled":   func(p *Profile) { p.TwitchUnlockEnabled = !p.TwitchUnlockEnabled },
		"SpotifyUnlockDisabled": func(p *Profile) { p.SpotifyUnlockDisabled = !p.SpotifyUnlockDisabled },
	} {
		next := base
		mutate(&next)
		if !winwsProfileChanged(base, next) {
			t.Errorf("%s: expected winwsProfileChanged=true", name)
		}
		if gameFilterSyncNeeded(activeOpts, true, next) {
			t.Errorf("%s: expected gameFilterSyncNeeded=false", name)
		}
	}

	// Toggling WatchdogEnabled / AntiCheatAuto / SynthOnStartup requires ZERO restarts.
	for name, mutate := range map[string]func(*Profile){
		"WatchdogEnabled": func(p *Profile) { p.WatchdogEnabled = !p.WatchdogEnabled },
		"AntiCheatAuto":   func(p *Profile) { p.AntiCheatAuto = !p.AntiCheatAuto },
		"SynthOnStartup":  func(p *Profile) { p.SynthOnStartup = !p.SynthOnStartup },
	} {
		next := base
		mutate(&next)
		if winwsProfileChanged(base, next) {
			t.Errorf("%s: expected winwsProfileChanged=false", name)
		}
		if gameFilterSyncNeeded(activeOpts, true, next) {
			t.Errorf("%s: expected gameFilterSyncNeeded=false", name)
		}
	}

	// Toggling DiscordECMPDisabled restarts ONLY GameFilter/ECMP, not winws2.
	ecmpToggle := base
	ecmpToggle.DiscordECMPDisabled = !base.DiscordECMPDisabled
	if winwsProfileChanged(base, ecmpToggle) {
		t.Errorf("DiscordECMPDisabled: expected winwsProfileChanged=false")
	}
	if !gameFilterSyncNeeded(activeOpts, true, ecmpToggle) {
		t.Errorf("DiscordECMPDisabled: expected gameFilterSyncNeeded=true")
	}

	// Toggling DSCPQoSDisabled updates seamlessly at runtime (0 restarts of winws2 or GameFilter/ECMP).
	dscpToggle := base
	dscpToggle.DSCPQoSDisabled = !base.DSCPQoSDisabled
	if winwsProfileChanged(base, dscpToggle) {
		t.Errorf("DSCPQoSDisabled: expected winwsProfileChanged=false")
	}
	if gameFilterSyncNeeded(activeOpts, true, dscpToggle) {
		t.Errorf("DSCPQoSDisabled: expected gameFilterSyncNeeded=false (seamless runtime toggle)")
	}

	// Changing GameFilterMode or DiscordVoiceMode must sync BOTH winws2 and GameFilter.
	for name, mutate := range map[string]func(*Profile){
		"GameFilterMode":   func(p *Profile) { p.GameFilterMode = "off" },
		"DiscordVoiceMode": func(p *Profile) { p.DiscordVoiceMode = "boost" },
	} {
		next := base
		mutate(&next)
		if !winwsProfileChanged(base, next) {
			t.Errorf("%s: expected winwsProfileChanged=true", name)
		}
		if !gameFilterSyncNeeded(activeOpts, true, next) {
			t.Errorf("%s: expected gameFilterSyncNeeded=true", name)
		}
	}

	// If GameFilter is not currently running while profile wants it running, sync is required.
	if !gameFilterSyncNeeded(activeOpts, false, base) {
		t.Errorf("expected gameFilterSyncNeeded=true when gfRunning=false and wantRun=true")
	}
}

func TestDNSBackupNetshTargetAndDiscordQUICRules(t *testing.T) {
	bIdx := &DNSBackup{InterfaceIndex: 14, InterfaceAlias: "Беспроводная сеть"}
	if got, err := bIdx.netshTarget(); err != nil || got != "14" {
		t.Fatalf("expected numeric InterfaceIndex '14', got %q err=%v", got, err)
	}
	bAlias := &DNSBackup{InterfaceIndex: 0, InterfaceAlias: "Ethernet"}
	if got, err := bAlias.netshTarget(); err != nil || got != "Ethernet" {
		t.Fatalf("expected fallback InterfaceAlias 'Ethernet', got %q err=%v", got, err)
	}
	bInvalid := &DNSBackup{InterfaceIndex: 0, InterfaceAlias: "bad;netsh"}
	if _, err := bInvalid.netshTarget(); err == nil {
		t.Fatalf("expected invalid alias rejected")
	}

	dir := t.TempDir()
	p := DefaultProfile()
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	args := BuildWinwsArgs(dir, p)

	var discordRule, quicFallbackRule string
	for _, a := range args {
		if strings.HasPrefix(a, "--hostlist-domains=") {
			if strings.Contains(a, "discordapp.net") && strings.Contains(a, "discordstatus.com") {
				discordRule = a
			}
			if strings.Contains(a, "instagram.com") && strings.Contains(a, "cdninstagram.com") {
				quicFallbackRule = a
			}
		}
	}
	for _, dom := range []string{"discord-attachments-uploads-prd.storage.googleapis.com", "attachments.discordapp.net"} {
		if !strings.Contains(discordRule, dom) {
			t.Errorf("DiscordTCPAndPhotos missing %q (got: %s)", dom, discordRule)
		}
	}
	for _, dom := range []string{"discord.com", "cdn.discordapp.com", "media.discordapp.net", "discord-attachments-uploads-prd.storage.googleapis.com", "x.com", "twitter.com", "twimg.com", "vidiq.com"} {
		if !strings.Contains(quicFallbackRule, dom) {
			t.Errorf("MetaAndAIQUICFallback missing %q (got: %s)", dom, quicFallbackRule)
		}
	}
}

func TestStage1WinDivertFiltersCompile(t *testing.T) {
	dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("WinDivert.dll not found: %v", err)
	}
	if err := gamefilter.CompileFilter(dllPath, MainWinwsRawFilter); err != nil {
		t.Fatalf("MainWinwsRawFilter failed WinDivert compile: %v (filter=%s)", err, MainWinwsRawFilter)
	}
	if err := gamefilter.CompileFilter(dllPath, ProbeWinwsRawFilter); err != nil {
		t.Fatalf("ProbeWinwsRawFilter failed WinDivert compile: %v (filter=%s)", err, ProbeWinwsRawFilter)
	}
}

func TestStage1BrainCircularCloudflareProbeAndTop3(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	p.YouTubeStrategy = "fake_clone_autottl"
	p.DiscordStrategy = "fake_clone_md5"
	p.CloudflareStrategy = "fakeddisorder_ts"
	p.GeneralStrategy = "fake_rst_disorder"
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}

	// Verify ipset-cloudflare.txt and Steam CDN exclusions exist
	cfBytes, err := os.ReadFile(filepath.Join(dir, "lists", "ipset-cloudflare.txt"))
	if err != nil || !strings.Contains(string(cfBytes), "104.16.0.0/13") || !strings.Contains(string(cfBytes), "2606:4700::/32") {
		t.Fatalf("invalid ipset-cloudflare.txt: err=%v len=%d", err, len(cfBytes))
	}
	exclBytes, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	for _, dom := range []string{"steampipe.akamaized.net", "steamcontent.com", "fastly.steamstatic.com", "pvp.net", "rgpub.io", "riotgames.com"} {
		if !strings.Contains(string(exclBytes), dom) {
			t.Errorf("kordon-ru-exclude.txt missing Steam/Riot exclusion %q", dom)
		}
	}

	args := BuildWinwsArgs(dir, p)
	joined := strings.Join(args, " ")
	for _, tok := range []string{
		"--wf-raw-filter=" + MainWinwsRawFilter,
		"kordon-brain.lua",
		"--lua-desync=kordon_rstdrop",
		"--lua-desync=kordon_circular:fails=2:retrans=2:window=45:key=discord",
		"--lua-desync=kordon_circular:fails=2:retrans=2:window=45:key=cloudflare",
		"--name=CloudflareCDN",
		"ipset-cloudflare.txt",
		":kstrat=1",
		"tls_client_hello_clone:blob=kclone",
		"tcp_md5",
		"ip_ttl=2",
		"ip6_hopbyhop",
		"fakeddisorder:",
		"rst:tcp_md5",
	} {
		if !strings.Contains(joined, tok) {
			t.Errorf("Stage 1 BuildWinwsArgs missing token %q", tok)
		}
	}

	// Default profile (YouTubeWSMode=="disabled") must omit GooglevideoWS and --wf-tcp-empty=1
	if strings.Contains(joined, "--name=GooglevideoWS") || strings.Contains(joined, "--wf-tcp-empty=1") {
		t.Errorf("default disabled YouTubeWSMode must omit GooglevideoWS and --wf-tcp-empty=1")
	}

	// Verify GooglevideoWS (when explicitly enabled) includes kordon_rstdrop (anti-RST) when brain is enabled,
	// omits kordon_circular (single synthesized YouTubeStrategy), and excludes redirector.googlevideo.com
	pWS := p
	pWS.YouTubeWSMode = "ws-disorder"
	wsJoined := strings.Join(BuildWinwsArgs(dir, pWS), " ")
	wsIdx := strings.Index(wsJoined, "--name=GooglevideoWS")
	if wsIdx < 0 {
		t.Fatalf("missing GooglevideoWS block when YouTubeWSMode=ws-disorder")
	}
	wsEnd := strings.Index(wsJoined[wsIdx:], "--new")
	wsBlock := wsJoined[wsIdx : wsIdx+wsEnd]
	if !strings.Contains(wsBlock, "kordon_rstdrop") {
		t.Errorf("GooglevideoWS must include kordon_rstdrop when brain is enabled: %s", wsBlock)
	}
	if strings.Contains(wsBlock, "kordon_circular") {
		t.Errorf("GooglevideoWS must NOT include kordon_circular: %s", wsBlock)
	}

	// Verify DiscordTCPAndPhotos precedes CloudflareCDN so Discord keeps its dedicated strategy
	dcIdx := strings.Index(joined, "--name=DiscordTCPAndPhotos")
	cfIdx := strings.Index(joined, "--name=CloudflareCDN")
	genIdx := strings.Index(joined, "--name=GeneralDomainTLS")
	if !(dcIdx > 0 && dcIdx < cfIdx && cfIdx < genIdx) {
		t.Errorf("invalid class order: dc=%d cf=%d gen=%d", dcIdx, cfIdx, genIdx)
	}

	// Verify DisableAntiDropECH opt-out omits brain hooks cleanly
	pOff := p
	pOff.DisableAntiDropECH = true
	offJoined := strings.Join(BuildWinwsArgs(dir, pOff), " ")
	if strings.Contains(offJoined, "kordon_rstdrop") || strings.Contains(offJoined, "kordon_circular") {
		t.Errorf("DisableAntiDropECH=true must omit kordon_rstdrop/kordon_circular")
	}

	// Verify BuildProbeWinwsArgs slot bounds
	probeArgs, slotMap := BuildProbeWinwsArgs(dir, Catalog)
	pJoined := strings.Join(probeArgs, " ")
	if !strings.Contains(pJoined, "--wf-raw-filter="+ProbeWinwsRawFilter) || !strings.Contains(pJoined, "--wf-dup-check=0") {
		t.Errorf("probe args missing expected filter/dup-check flags")
	}
	if slotMap["direct_none"] != 0 {
		t.Errorf("expected direct_none slot=0, got %d", slotMap["direct_none"])
	}
	nonDirect := 0
	for _, spec := range Catalog {
		if spec.ID == "direct_none" {
			continue
		}
		nonDirect++
		slot, ok := slotMap[spec.ID]
		if !ok || slot < 1 {
			t.Fatalf("missing/invalid probe slot for %s: %d (ok=%v)", spec.ID, slot, ok)
		}
		maxPort := ProbePortBase + slot*ProbePortStride + ProbePortStride - 1
		if maxPort > ProbePortMax {
			t.Fatalf("slot %d for %s exceeds ProbePortMax (%d > %d)", slot, spec.ID, maxPort, ProbePortMax)
		}
	}
	if nonDirect != 15 {
		t.Errorf("expected 15 non-direct strategies, got %d", nonDirect)
	}

	// Verify pickTopForClass returns Top-3 distinct ranked winners, prefers multi-fake over hostfakesplit/seqovl on CF/Discord ties, and skips 0-passed fallbacks
	scores := []ClassScore{
		{StrategyID: "s_dead", Passed: 0, Total: 4, AvgLatencyMs: 0},
		{StrategyID: "seqovl_clean", Passed: 4, Total: 4, AvgLatencyMs: 80},
		{StrategyID: "hostfakesplit_ts", Passed: 4, Total: 4, AvgLatencyMs: 75},
		{StrategyID: "fake_ts_up", Passed: 4, Total: 4, AvgLatencyMs: 120},
		{StrategyID: "fake_clone_md5", Passed: 4, Total: 4, AvgLatencyMs: 100},
		{StrategyID: "fake_badsum_disorder", Passed: 2, Total: 4, AvgLatencyMs: 90},
	}
	cfTop := pickTopForClass(ClassCloudflare, scores, "fake_ts_sferum", 3)
	if len(cfTop) != 3 || cfTop[0] != "fake_clone_md5" || cfTop[1] != "fake_ts_up" || cfTop[2] != "hostfakesplit_ts" {
		t.Fatalf("unexpected Cloudflare Top-3 ranking: %v", cfTop)
	}

	// Verify pickTopForClass strictly prefers direct_none for ClassGames on Passed ties (zero interference when unblocked!)
	gameScoresTie := []ClassScore{
		{StrategyID: "fake_ts_sferum", Passed: 6, Total: 6, AvgLatencyMs: 246},
		{StrategyID: "direct_none", Passed: 6, Total: 6, AvgLatencyMs: 308},
	}
	if gmTie := pickTopForClass(ClassGames, gameScoresTie, "direct_none", 3); len(gmTie) == 0 || gmTie[0] != "direct_none" {
		t.Fatalf("expected direct_none to win ClassGames on 6/6 tie, got %v", gmTie)
	}
	gameScoresBlocked := []ClassScore{
		{StrategyID: "fake_ts_sferum", Passed: 6, Total: 6, AvgLatencyMs: 246},
		{StrategyID: "direct_none", Passed: 2, Total: 6, AvgLatencyMs: 120},
	}
	if gmBlk := pickTopForClass(ClassGames, gameScoresBlocked, "direct_none", 3); len(gmBlk) == 0 || gmBlk[0] != "fake_ts_sferum" {
		t.Fatalf("expected fake_ts_sferum to beat direct_none when Games are blocked (6/6 vs 2/6), got %v", gmBlk)
	}

	// Verify winwsProfileChanged tracks new Stage 1 fields without disturbing GameFilter
	activeOpts := gameFilterOptionsForProfile(p)
	pCF := p
	pCF.CloudflareStrategy = "fake_ts_sferum"
	if !winwsProfileChanged(p, pCF) || gameFilterSyncNeeded(activeOpts, true, pCF) {
		t.Errorf("CloudflareStrategy change should restart winws2 ONLY")
	}
	pBrain := p
	pBrain.DisableAntiDropECH = true
	if !winwsProfileChanged(p, pBrain) || gameFilterSyncNeeded(activeOpts, true, pBrain) {
		t.Errorf("DisableAntiDropECH change should restart winws2 ONLY")
	}
	pFB := p
	pFB.FallbackStrategies = map[ServiceClass][]string{ClassGeneral: {"fake_clone_md5"}}
	if !winwsProfileChanged(p, pFB) || gameFilterSyncNeeded(activeOpts, true, pFB) {
		t.Errorf("FallbackStrategies change should restart winws2 ONLY")
	}

	// Verify EffectiveQUICDropDomains includes AI + Twitch + custom user domain without duplicates
	p.QUICDropDomains = []string{"slow-site.com", "INSTAGRAM.COM"}
	qdoms := EffectiveQUICDropDomains(p)
	seen := make(map[string]bool)
	for _, d := range qdoms {
		if seen[d] {
			t.Errorf("duplicate domain in EffectiveQUICDropDomains: %q", d)
		}
		seen[d] = true
	}
	if !seen["slow-site.com"] || !seen["instagram.com"] || !seen["usher.ttvnw.net"] || !seen["claude.ai"] {
		t.Errorf("EffectiveQUICDropDomains missing expected entries: %v", qdoms)
	}

	// Verify x.com is routed under ClassCloudflare in DefaultHealthTargets and Site Doctor matches x.com + api.x.com
	foundXInCF := false
	for _, tgt := range DefaultHealthTargets {
		if tgt.Host == "x.com" {
			if tgt.Class != ClassCloudflare {
				t.Errorf("expected x.com in ClassCloudflare, got %s", tgt.Class)
			}
			foundXInCF = true
		}
	}
	if !foundXInCF {
		t.Errorf("expected x.com in DefaultHealthTargets")
	}
	if !isHostInDomainList("x.com", qdoms) || !isHostInDomainList("api.x.com", qdoms) || isHostInDomainList("notx.com", qdoms) {
		t.Errorf("unexpected isHostInDomainList behavior for x.com")
	}

	// Verify Discord CDN/Media, X.com, and Instagram all enforce Check32K=true with real >24-128KB paths
	want32K := map[string]string{
		"cdn.discordapp.com":   "/assets/og_img_discord_home.png",
		"media.discordapp.net": "/assets/og_img_discord_home.png",
		"x.com":                "/home",
		"www.instagram.com":    "/",
	}
	found32K := make(map[string]bool)
	for _, tgt := range DefaultHealthTargets {
		if wantPath, ok := want32K[tgt.Host]; ok {
			if !tgt.Check32K || tgt.Path != wantPath {
				t.Errorf("target %s must have Check32K=true and Path=%q (got Check32K=%v Path=%q)", tgt.Host, wantPath, tgt.Check32K, tgt.Path)
			}
			found32K[tgt.Host] = true
		}
	}
	for host := range want32K {
		if !found32K[host] {
			t.Errorf("DefaultHealthTargets missing %s", host)
		}
	}

	// Verify Watchdog stale failure reset (a 24-minute-old pre-match fail must NOT count as consecutive!)
	base := time.Date(2026, 12, 20, 13, 13, 49, 0, time.UTC)
	if watchdogFailStale(base, base.Add(4*time.Minute), 4*time.Minute) {
		t.Errorf("expected 4m gap to still count as consecutive")
	}
	if !watchdogFailStale(base, base.Add(24*time.Minute), 4*time.Minute) {
		t.Errorf("expected 24m gap across a game session to be treated as stale and reset")
	}

	// Verify Stage 2 Cloudflare IP detection, host classification & OpenWrt/Keenetic nfqws2 router export
	if !IsCloudflareIP(net.ParseIP("162.159.140.229")) || !IsCloudflareIP(net.ParseIP("172.66.0.227")) {
		t.Errorf("expected Cloudflare IPs to match IsCloudflareIP")
	}
	if IsCloudflareIP(net.ParseIP("57.144.222.34")) || IsCloudflareIP(net.ParseIP("142.251.151.4")) {
		t.Errorf("expected non-Cloudflare IPs not to match IsCloudflareIP")
	}
	if classifyHostForStrategy("www.youtube.com", net.ParseIP("142.251.151.4")) != ClassYouTube ||
		classifyHostForStrategy("cdn.discordapp.com", net.ParseIP("162.159.133.233")) != ClassDiscord ||
		classifyHostForStrategy("x.com", net.ParseIP("172.66.0.227")) != ClassCloudflare ||
		classifyHostForStrategy("www.instagram.com", net.ParseIP("57.144.222.34")) != ClassGeneral {
		t.Errorf("unexpected classifyHostForStrategy classification")
	}
	rExp := BuildRouterExport(p)
	if !strings.Contains(rExp.Config, "NFQWS2_OPT=") || !strings.Contains(rExp.Config, "--lua-desync=") {
		t.Errorf("router export missing NFQWS2_OPT or --lua-desync: %s", rExp.Config)
	}
	if strings.Contains(rExp.Config, "--wf-") {
		t.Errorf("router export must not contain Windows-only --wf- flags: %s", rExp.Config)
	}
}

func TestGitHubFastlyExclusionAndTwitchQUICFallback(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	exclRaw, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	excl := string(exclRaw)
	for _, dom := range []string{"github.com", "githubusercontent.com", "githubassets.com"} {
		if !strings.Contains(excl, dom) {
			t.Errorf("kordon-ru-exclude.txt missing Fastly/GitHub exclusion %q", dom)
		}
	}

	quicDomains := EffectiveQUICDropDomains(p)
	quicJoined := strings.Join(quicDomains, ",")
	for _, dom := range []string{"twitch.tv", "twitchcdn.net", "jtvnw.net", "ttvnw.net", "live-video.net"} {
		if !strings.Contains(quicJoined, dom) {
			t.Errorf("EffectiveQUICDropDomains missing Twitch QUIC-drop domain %q", dom)
		}
	}
}

func TestZapret2v109WssizeFixerAndApplist(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}

	// Default profile: YouTubeWSMode is "disabled" (no GooglevideoWS, no --wf-tcp-empty=1, no --applist CPU overhead)
	if p.YouTubeWSMode != "disabled" {
		t.Fatalf("expected default YouTubeWSMode=disabled, got %q", p.YouTubeWSMode)
	}
	defArgs := BuildWinwsArgs(dir, p)
	defJoined := strings.Join(defArgs, " ")
	for _, forbid := range []string{"--name=GooglevideoWS", "--wf-tcp-empty=1", "--applist=", "--filter-applist="} {
		if strings.Contains(defJoined, forbid) {
			t.Errorf("default profile must not emit %q: %s", forbid, defJoined)
		}
	}

	// Explicit ws-disorder mode: official wssize_fixer (scale=6 -> 4.19MB window), c.youtube.com coverage,
	// redirector.googlevideo.com excluded to YouTubeTCP, synthesized YouTubeStrategy YTArgs fakes present,
	// legacy wssize-compensate gone.
	pWS := p
	pWS.YouTubeWSMode = "ws-disorder"
	args := BuildWinwsArgs(dir, pWS)
	joined := strings.Join(args, " ")
	for _, must := range []string{
		"--hostlist-domains=googlevideo.com,c.youtube.com",
		"--hostlist-exclude-domains=redirector.googlevideo.com",
		"--lua-desync=wssize_fixer:wsize=1:scale=6",
		"tls_sochi_park",
	} {
		if !strings.Contains(joined, must) {
			t.Errorf("expected %q in GooglevideoWS args, got: %s", must, joined)
		}
	}
	if strings.Contains(joined, "wssize-compensate") || strings.Contains(joined, "wssize_compensate") {
		t.Errorf("legacy wssize-compensate must not be emitted once wssize_fixer is active")
	}
	if strings.Contains(joined, "--applist=") || strings.Contains(joined, "--filter-applist=") {
		t.Errorf("empty ExcludeApps must not emit --applist (avoids winws2 netstat scan CPU)")
	}

	// Verify NormalizeExcludeApps sanitization
	apps := NormalizeExcludeApps([]string{
		`C:\Program Files (x86)\Steam\Steam.exe`,
		"qbittorrent",
		"STEAM.EXE",
		"bad app name.exe",
		"inject,comma.exe",
		"  sber.exe  ",
	})
	wantApps := []string{"steam.exe", "qbittorrent.exe", "sber.exe"}
	if strings.Join(apps, ",") != strings.Join(wantApps, ",") {
		t.Fatalf("NormalizeExcludeApps = %v, want %v", apps, wantApps)
	}

	// Non-empty ExcludeApps emits --applist and puts AppExcludeTCP/UDP BEFORE DiscordTCPAndPhotos (and GooglevideoWS when enabled)
	pApps := p
	pApps.ExcludeApps = []string{`C:\Steam\Steam.exe`, "qbittorrent"}
	argsApps := BuildWinwsArgs(dir, pApps)
	joinedApps := strings.Join(argsApps, " ")
	if !strings.Contains(joinedApps, "--applist=kordon_excl:steam.exe,qbittorrent.exe") {
		t.Errorf("missing normalized --applist flag: %s", joinedApps)
	}
	idxAppDef := strings.Index(joinedApps, "--name=AppExcludeTCP")
	idxDCDef := strings.Index(joinedApps, "--name=DiscordTCPAndPhotos")
	if idxAppDef < 0 || idxDCDef < 0 || idxAppDef >= idxDCDef {
		t.Errorf("AppExcludeTCP must precede DiscordTCPAndPhotos when WS disabled (app=%d dc=%d)", idxAppDef, idxDCDef)
	}

	pAppsWS := pWS
	pAppsWS.ExcludeApps = pApps.ExcludeApps
	joinedAppsWS := strings.Join(BuildWinwsArgs(dir, pAppsWS), " ")
	idxApp := strings.Index(joinedAppsWS, "--name=AppExcludeTCP")
	idxYT := strings.Index(joinedAppsWS, "--name=GooglevideoWS")
	idxDC := strings.Index(joinedAppsWS, "--name=DiscordTCPAndPhotos")
	if idxApp < 0 || idxYT < 0 || idxDC < 0 || idxApp >= idxYT || idxApp >= idxDC {
		t.Errorf("AppExcludeTCP must precede GooglevideoWS and DiscordTCPAndPhotos (app=%d yt=%d dc=%d)", idxApp, idxYT, idxDC)
	}

	// Updating ExcludeApps triggers winws2 reload ONLY (never drops GameFilter/ECMP Discord voice!)
	if !winwsProfileChanged(p, pApps) {
		t.Errorf("expected winwsProfileChanged=true when ExcludeApps changes")
	}
	if gameFilterSyncNeeded(gameFilterOptionsForProfile(p), true, pApps) {
		t.Errorf("expected gameFilterSyncNeeded=false when only ExcludeApps changes")
	}
}

func TestEpicGamesAndP0P1ProfileRouterISPExcludes(t *testing.T) {
	// 1. Profile.Clone() deep-copy isolation
	orig := DefaultProfile()
	orig.CustomDomains = []string{"a.example"}
	orig.ExcludeDomains = []string{"b.example", "2001:db8::1"}
	orig.ExcludeApps = []string{"steam.exe"}
	orig.PinnedStrategies = map[string]string{"x.com": "fake_ts_up"}
	orig.BlockedYTClusters = []string{"sn-abc"}
	orig.QUICDropDomains = []string{"q.example"}
	cp := orig.Clone()
	cp.CustomDomains[0] = "mutated"
	cp.ExcludeDomains[0] = "mutated"
	cp.ExcludeApps[0] = "mutated"
	cp.PinnedStrategies["x.com"] = "mutated"
	cp.BlockedYTClusters[0] = "mutated"
	cp.QUICDropDomains[0] = "mutated"
	cp.FallbackStrategies[ClassDiscord][0] = "mutated"
	if orig.CustomDomains[0] != "a.example" ||
		orig.ExcludeDomains[0] != "b.example" ||
		orig.ExcludeApps[0] != "steam.exe" ||
		orig.PinnedStrategies["x.com"] != "fake_ts_up" ||
		orig.BlockedYTClusters[0] != "sn-abc" ||
		orig.QUICDropDomains[0] != "q.example" ||
		orig.FallbackStrategies[ClassDiscord][0] == "mutated" {
		t.Fatalf("Profile.Clone() leaked mutable reference to original: %+v", orig)
	}

	// 2. GamesSignalingTCP uses --import=h, kordon_rstdrop/kordon_circular, excludes Epic store/Akamai/CloudFront/Steam
	// and EnsureUserLists writes /128 for IPv6 exclusions.
	dir := t.TempDir()
	gp := DefaultProfile()
	gp.GamesStrategy = "fake_ts_sferum"
	gp.ExcludeDomains = []string{"1.2.3.4", "2001:db8::1", "198.51.100.0/24"}
	if err := EnsureUserLists(dir, gp); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	ipExclBytes, err := os.ReadFile(filepath.Join(dir, "lists", "ipset-exclude-user.txt"))
	if err != nil {
		t.Fatalf("read ipset-exclude-user.txt: %v", err)
	}
	ipExcl := string(ipExclBytes)
	for _, want := range []string{"1.2.3.4/32", "2001:db8::1/128", "198.51.100.0/24"} {
		if !strings.Contains(ipExcl, want) {
			t.Errorf("ipset-exclude-user.txt missing %q (got: %s)", want, ipExcl)
		}
	}
	args := BuildWinwsArgs(dir, gp)
	joined := strings.Join(args, " ")
	gmIdx := strings.Index(joined, "--name=GamesSignalingTCP")
	if gmIdx < 0 {
		t.Fatalf("missing GamesSignalingTCP block when GamesStrategy!=direct_none")
	}
	gmEnd := strings.Index(joined[gmIdx:], "--new")
	gmBlock := joined[gmIdx : gmIdx+gmEnd]
	for _, must := range []string{"--import=h", "kordon_rstdrop", "kordon_circular", "store.epicgames.com", "www.epicgames.com", "ak.epicgames.com", "distro.on.epicgames.com"} {
		if !strings.Contains(gmBlock, must) {
			t.Errorf("GamesSignalingTCP missing %q (block: %s)", must, gmBlock)
		}
	}
	for _, forbid := range []string{"steampowered.com", "steamstatic.com"} {
		if strings.Contains(gmBlock, forbid) {
			t.Errorf("GamesSignalingTCP must not hijack %q (block: %s)", forbid, gmBlock)
		}
	}

	// Verify static engine/lists/list-exclude.txt does NOT hardcode bare epicgames.com / epicgames.dev / unrealengine.com
	// (so GamesStrategy != "direct_none" can protect GamesSignalingTCP), while EnsureUserLists adds them dynamically
	// to kordon-ru-exclude.txt when GamesStrategy == "direct_none".
	staticExclBytes, err := os.ReadFile(filepath.Join("..", "..", "engine", "lists", "list-exclude.txt"))
	if err != nil {
		t.Fatalf("read static engine/lists/list-exclude.txt: %v", err)
	}
	staticLines := make(map[string]bool)
	for _, ln := range strings.Split(string(staticExclBytes), "\n") {
		staticLines[strings.TrimSpace(strings.ToLower(ln))] = true
	}
	for _, apex := range []string{"epicgames.com", "epicgames.dev", "unrealengine.com"} {
		if staticLines[apex] {
			t.Errorf("static engine/lists/list-exclude.txt must not hardcode %q (nullifies GamesSignalingTCP when GamesStrategy!=direct_none)", apex)
		}
	}
	for _, cdnKeep := range []string{"epicgamescdn.com", "fastly-download.epicgames.com"} {
		if !staticLines[cdnKeep] {
			t.Errorf("static engine/lists/list-exclude.txt must keep CDN exclusion %q", cdnKeep)
		}
	}
	directDir := t.TempDir()
	directProf := DefaultProfile()
	directProf.GamesStrategy = "direct_none"
	if err := EnsureUserLists(directDir, directProf); err != nil {
		t.Fatalf("EnsureUserLists(direct_none): %v", err)
	}
	dynExclBytes, err := os.ReadFile(filepath.Join(directDir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt(direct_none): %v", err)
	}
	dynLines := make(map[string]bool)
	for _, ln := range strings.Split(string(dynExclBytes), "\n") {
		dynLines[strings.TrimSpace(strings.ToLower(ln))] = true
	}
	for _, apex := range []string{"epicgames.com", "epicgames.dev", "unrealengine.com"} {
		if !dynLines[apex] {
			t.Errorf("kordon-ru-exclude.txt must dynamically include %q when GamesStrategy==direct_none", apex)
		}
	}

	// Verify store.epicgames.com (>24KB) is in DefaultHealthTargets for ClassGames
	foundStore := false
	for _, tgt := range DefaultHealthTargets {
		if tgt.Class == ClassGames && tgt.Host == "store.epicgames.com" && tgt.Check32K {
			foundStore = true
			break
		}
	}
	if !foundStore {
		t.Fatalf("expected DefaultHealthTargets to contain store.epicgames.com with Check32K=true")
	}

	// 3. BuildRouterExport contains ZERO Kordon-only custom blobs
	for _, spec := range Catalog {
		if spec.ID == "direct_none" {
			continue
		}
		rp := DefaultProfile()
		rp.YouTubeStrategy = spec.ID
		rp.DiscordStrategy = spec.ID
		rp.CloudflareStrategy = spec.ID
		rp.GeneralStrategy = spec.ID
		exp := BuildRouterExport(rp)
		for _, bad := range []string{"tls_sochi_park", "tls_sferum", "tls_google", "tls_4pda", "zero4", "kclone", "blob=stun", "tls_client_hello_clone"} {
			if strings.Contains(exp.Config, bad) {
				t.Errorf("BuildRouterExport(%s) leaked Kordon-only token %q", spec.ID, bad)
			}
		}
	}

	// 4. ISPProfileStore preserves CloudflareStrategy and deep-clones FallbackStrategies
	st := NewISPProfileStore(filepath.Join(t.TempDir(), "isp.json"))
	sig := NetworkSignature{InterfaceName: "Ethernet", Key: "Ethernet|192.168.1.0/24"}
	sp := DefaultProfile()
	sp.CloudflareStrategy = "fakeddisorder_ts"
	sp.FallbackStrategies = map[ServiceClass][]string{ClassCloudflare: {"fakeddisorder_ts", "fake_ts_sferum"}}
	if err := st.Save(sig, sp); err != nil {
		t.Fatalf("ISPProfileStore.Save: %v", err)
	}
	ent, ok := st.Lookup(sig.Key)
	if !ok || ent.CloudflareStrategy != "fakeddisorder_ts" || len(ent.FallbackStrategies[ClassCloudflare]) != 2 {
		t.Fatalf("ISPProfileStore missing CloudflareStrategy/FallbackStrategies: ok=%v ent=%+v", ok, ent)
	}
	ent.FallbackStrategies[ClassCloudflare][0] = "mutated"
	ent2, _ := st.Lookup(sig.Key)
	if ent2.FallbackStrategies[ClassCloudflare][0] != "fakeddisorder_ts" {
		t.Fatalf("ISPProfileStore.Lookup leaked mutable FallbackStrategies slice")
	}

	// 5. NormalizeExcludeEntry accepts IPv4, IPv6, CIDR, and domains
	cases := map[string]string{
		"example.com":         "example.com",
		"https://Foo.Bar/x":   "foo.bar",
		"1.2.3.4":             "1.2.3.4",
		"2001:db8::1":         "2001:db8::1",
		"198.51.100.42/24":    "198.51.100.0/24",
		"2001:db8::5/32":      "2001:db8::/32",
		"not valid host":      "",
		"":                    "",
	}
	for in, want := range cases {
		if got := NormalizeExcludeEntry(in); got != want {
			t.Errorf("NormalizeExcludeEntry(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRobloxAkamaiExclusionAndSafeCDNChain(t *testing.T) {
	if CurrentSynthVersion != 13 {
		t.Fatalf("expected CurrentSynthVersion == 13 to auto-upgrade old profiles with EU GGC synthesis & 3-tier YouTube tie-break, got %d", CurrentSynthVersion)
	}

	// 1. Default GamesStrategy=direct_none: roblox.com & rbxcdn.com MUST be in kordon-ru-exclude.txt
	// so they never fall through to GeneralDomainTLS (Akamai-hostile fake_ts_sferum/fakedsplit).
	dir := t.TempDir()
	pDirect := DefaultProfile()
	if err := EnsureUserLists(dir, pDirect); err != nil {
		t.Fatalf("EnsureUserLists(direct_none): %v", err)
	}
	exclRaw, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	excl := string(exclRaw)
	for _, dom := range []string{"roblox.com", "rbxcdn.com", "epicgames.com", "fortnite.com"} {
		if !strings.Contains(excl, "\n"+dom+"\n") {
			t.Errorf("direct_none kordon-ru-exclude.txt missing %q", dom)
		}
	}
	directJoined := strings.Join(BuildWinwsArgs(dir, pDirect), " ")
	if strings.Contains(directJoined, "--name=RobloxCDN") || strings.Contains(directJoined, "--name=GamesSignalingTCP") {
		t.Errorf("direct_none must not emit RobloxCDN or GamesSignalingTCP")
	}
	for _, qd := range EffectiveQUICDropDomains(pDirect) {
		if qd == "roblox.com" || qd == "rbxcdn.com" {
			t.Errorf("direct_none must not drop QUIC for %q", qd)
		}
	}
	routerDirect := BuildRouterExport(pDirect)
	if !strings.Contains(routerDirect.Config, "roblox.com,rbxcdn.com") {
		t.Errorf("direct_none router export must exclude roblox.com,rbxcdn.com: %s", routerDirect.Config)
	}

	// 2. When GamesStrategy is Akamai-hostile (e.g. fake_ts_sferum, fake_sochi_disorder, hostfakesplit_ts,
	// fake_autottl_disorder, fake_clone_md5, fakedsplit_clean, fakeddisorder_ts, fake_seqack_disorder, syndata, seqovl_clean),
	// RobloxCDN MUST be emitted BEFORE GamesSignalingTCP/GeneralDomainTLS using strictly Akamai-safe strategies!
	hostileStrategies := []string{
		"fake_ts_sferum",
		"fake_sochi_disorder",
		"fake_autottl_disorder",
		"fake_clone_md5",
		"hostfakesplit_ts",
		"fakedsplit_clean",
		"fakeddisorder_ts",
		"fake_seqack_disorder",
		"fake_syndata_disorder",
		"seqovl_clean",
	}
	for _, hostile := range hostileStrategies {
		if isAkamaiSafeStrategy(hostile) {
			t.Errorf("strategy %q must NOT be marked Akamai-safe", hostile)
		}
		p := DefaultProfile()
		p.GamesStrategy = hostile
		p.GeneralStrategy = hostile
		p.CloudflareStrategy = hostile
		p.YouTubeStrategy = hostile
		p.DiscordStrategy = hostile
		p.FallbackStrategies = map[ServiceClass][]string{
			ClassGames:      {hostile},
			ClassGeneral:    {hostile},
			ClassCloudflare: {hostile},
			ClassYouTube:    {hostile},
			ClassDiscord:    {hostile},
		}
		chain := buildRobloxCDNChain(p)
		if len(chain) < 2 {
			t.Fatalf("buildRobloxCDNChain(%s) len=%d, want >=2 (%v)", hostile, len(chain), chain)
		}
		for _, id := range chain {
			if !isAkamaiSafeStrategy(id) || id == "direct_none" {
				t.Errorf("buildRobloxCDNChain(%s) emitted unsafe/direct strategy %q (%v)", hostile, id, chain)
			}
		}

		dirH := t.TempDir()
		if err := EnsureUserLists(dirH, p); err != nil {
			t.Fatalf("EnsureUserLists(%s): %v", hostile, err)
		}
		exclH, _ := os.ReadFile(filepath.Join(dirH, "lists", "kordon-ru-exclude.txt"))
		if strings.Contains(string(exclH), "rbxcdn.com") || strings.Contains(string(exclH), "roblox.com") {
			t.Errorf("non-direct GamesStrategy=%s must not exclude roblox.com/rbxcdn.com from bypass", hostile)
		}

		joined := strings.Join(BuildWinwsArgs(dirH, p), " ")
		rbxIdx := strings.Index(joined, "--name=RobloxCDN")
		gmIdx := strings.Index(joined, "--name=GamesSignalingTCP")
		cfIdx := strings.Index(joined, "--name=CloudflareCDN")
		genIdx := strings.Index(joined, "--name=GeneralDomainTLS")
		if rbxIdx < 0 || cfIdx < 0 || genIdx < 0 || !(rbxIdx < cfIdx && cfIdx < genIdx) {
			t.Fatalf("%s: invalid block ordering rbx=%d gm=%d cf=%d gen=%d", hostile, rbxIdx, gmIdx, cfIdx, genIdx)
		}
		if gmIdx >= 0 && rbxIdx >= gmIdx {
			t.Fatalf("%s: RobloxCDN must precede GamesSignalingTCP (rbx=%d gm=%d)", hostile, rbxIdx, gmIdx)
		}
		rbxEnd := strings.Index(joined[rbxIdx:], "--new")
		rbxBlock := joined[rbxIdx : rbxIdx+rbxEnd]
		if !strings.Contains(rbxBlock, "--hostlist-domains=rbxcdn.com") || !strings.Contains(rbxBlock, "--import=h") {
			t.Errorf("%s: RobloxCDN missing hostlist/import=h: %s", hostile, rbxBlock)
		}
		if !strings.Contains(rbxBlock, "--payload=http_req") {
			t.Errorf("%s: RobloxCDN filters port 80 and must emit --payload=http_req: %s", hostile, rbxBlock)
		}
		for _, badTok := range []string{"seqovl=661", "fakedsplit:", "fakeddisorder:", "syndata:", "tls_sochi_park", "hostfakesplit:", "ip_autottl=-2,1-20"} {
			if strings.Contains(rbxBlock, badTok) && badTok != "ip_autottl=-2,1-20" {
				t.Errorf("%s: RobloxCDN leaked Akamai-hostile token %q: %s", hostile, badTok, rbxBlock)
			}
			if badTok == "ip_autottl=-2,1-20" && strings.Contains(rbxBlock, "blob=stun2:ip_autottl=-2,1-20") {
				t.Errorf("%s: RobloxCDN leaked fake_autottl_disorder token %q: %s", hostile, badTok, rbxBlock)
			}
		}
		if gmIdx >= 0 {
			gmEnd := strings.Index(joined[gmIdx:], "--new")
			gmBlock := joined[gmIdx : gmIdx+gmEnd]
			if strings.Contains(gmBlock, "rbxcdn.com") {
				t.Errorf("%s: GamesSignalingTCP must not duplicate rbxcdn.com: %s", hostile, gmBlock)
			}
		}

		// Router export for non-direct GamesStrategy must ALSO emit Akamai-safe rbxcdn.com rule BEFORE General!
		routerHostile := BuildRouterExport(p)
		rRbxIdx := strings.Index(routerHostile.Config, "--hostlist-domains=rbxcdn.com")
		rGenIdx := strings.Index(routerHostile.Config, "# 6. Остальные заблокированные сайты")
		if rRbxIdx < 0 || rGenIdx < 0 || rRbxIdx >= rGenIdx {
			t.Errorf("%s: BuildRouterExport missing Akamai-safe rbxcdn.com block before General: %s", hostile, routerHostile.Config)
		} else {
			rRbxEnd := strings.Index(routerHostile.Config[rRbxIdx:], "--new")
			rRbxBlock := routerHostile.Config[rRbxIdx : rRbxIdx+rRbxEnd]
			for _, badTok := range []string{"seqovl=661", "fakedsplit:", "fakeddisorder:", "syndata:", "tls_sochi_park", "hostfakesplit:"} {
				if strings.Contains(rRbxBlock, badTok) {
					t.Errorf("%s: BuildRouterExport rbxcdn.com block leaked Akamai-hostile token %q: %s", hostile, badTok, rRbxBlock)
				}
			}
		}
		if !strings.Contains(routerHostile.Config, ",roblox.com,rbxcdn.com\n--payload=quic_initial") {
			t.Errorf("%s: BuildRouterExport missing QUIC drop for roblox.com,rbxcdn.com", hostile)
		}
	}

	// 3. When GamesStrategy IS Akamai-safe, buildRobloxCDNChain prioritizes it and skips unsafe fallbacks
	pSafe := DefaultProfile()
	pSafe.GamesStrategy = "fake_tcpseg_md5"
	pSafe.FallbackStrategies = map[ServiceClass][]string{
		ClassGames: {"fake_tcpseg_md5", "fake_sochi_disorder", "fake_badsum_disorder"},
	}
	safeChain := buildRobloxCDNChain(pSafe)
	if len(safeChain) < 2 || safeChain[0] != "fake_tcpseg_md5" || safeChain[1] != "fake_clone_autottl" {
		t.Fatalf("unexpected Akamai-safe chain prioritization: %v", safeChain)
	}
	qDoms := EffectiveQUICDropDomains(pSafe)
	if !isHostInDomainList("tr.rbxcdn.com", qDoms) || !isHostInDomainList("www.roblox.com", qDoms) {
		t.Errorf("non-direct GamesStrategy should drop QUIC for roblox.com and rbxcdn.com (got: %v)", qDoms)
	}

	// 4. DefaultHealthTargets includes sc0ak.rbxcdn.com/test-50kb.png & www.roblox.com under ClassGames with Check32K=true
	var foundRobloxCDN, foundRobloxWeb bool
	for _, tgt := range DefaultHealthTargets {
		if tgt.Class == ClassGames && tgt.Host == "sc0ak.rbxcdn.com" && tgt.Path == "/test-50kb.png" && tgt.Check32K {
			foundRobloxCDN = true
		}
		if tgt.Class == ClassGames && tgt.Host == "www.roblox.com" && tgt.Check32K {
			foundRobloxWeb = true
		}
	}
	if !foundRobloxCDN || !foundRobloxWeb {
		t.Fatalf("DefaultHealthTargets missing Roblox ClassGames targets (cdn=%v web=%v)", foundRobloxCDN, foundRobloxWeb)
	}

	// 5. pickTopForClass(ClassGames) prefers Akamai-safe over Akamai-hostile on Passed ties (when direct_none loses)
	tiedBlockedGames := []ClassScore{
		{StrategyID: "direct_none", Passed: 6, Total: 10, AvgLatencyMs: 90},
		{StrategyID: "fake_sochi_disorder", Passed: 10, Total: 10, AvgLatencyMs: 180},
		{StrategyID: "fake_tcpseg_md5", Passed: 10, Total: 10, AvgLatencyMs: 220},
		{StrategyID: "fake_clone_autottl", Passed: 10, Total: 10, AvgLatencyMs: 250},
	}
	topGames := pickTopForClass(ClassGames, tiedBlockedGames, "direct_none", 3)
	if len(topGames) != 3 || topGames[0] != "fake_tcpseg_md5" || topGames[1] != "fake_clone_autottl" || topGames[2] != "fake_sochi_disorder" {
		t.Fatalf("expected ClassGames tie-break to rank Akamai-safe strategies ahead of fake_sochi_disorder, got %v", topGames)
	}

	// 5b. pickTopForClass(ClassCloudflare / ClassDiscord) prefers clean strategies over fake_rst_disorder on Passed ties
	cfRstTie := []ClassScore{
		{StrategyID: "fake_rst_disorder", Passed: 6, Total: 6, AvgLatencyMs: 90},
		{StrategyID: "fake_ts_up", Passed: 6, Total: 6, AvgLatencyMs: 210},
		{StrategyID: "seqovl_clean", Passed: 6, Total: 6, AvgLatencyMs: 80},
	}
	cfRstTop := pickTopForClass(ClassCloudflare, cfRstTie, "fake_ts_up", 3)
	if len(cfRstTop) != 3 || cfRstTop[0] != "fake_ts_up" || cfRstTop[1] != "seqovl_clean" || cfRstTop[2] != "fake_rst_disorder" {
		t.Fatalf("expected ClassCloudflare to rank clean strategies ahead of fake_rst_disorder on tie, got %v", cfRstTop)
	}
	dcRstTop := pickTopForClass(ClassDiscord, cfRstTie, "fake_ts_up", 3)
	if len(dcRstTop) != 3 || dcRstTop[0] != "fake_ts_up" || dcRstTop[1] != "seqovl_clean" || dcRstTop[2] != "fake_rst_disorder" {
		t.Fatalf("expected ClassDiscord to rank clean strategies ahead of fake_rst_disorder on tie, got %v", dcRstTop)
	}

	// 6. classifyHostForStrategy recognizes Roblox & Epic hosts as ClassGames
	for _, h := range []string{"tr.rbxcdn.com", "sc0ak.rbxcdn.com", "www.roblox.com", "store.epicgames.com", "fortnite.com"} {
		if got := classifyHostForStrategy(h, net.ParseIP("84.53.172.225")); got != ClassGames {
			t.Errorf("classifyHostForStrategy(%q) = %q, want %q", h, got, ClassGames)
		}
	}
}

func TestPickTopForClassYouTubePrefersHopIndependentOnTie(t *testing.T) {
	tied := []ClassScore{
		{StrategyID: "fakedsplit_clean", Passed: 6, Total: 6, AvgLatencyMs: 200},
		{StrategyID: "fake_clone_autottl", Passed: 6, Total: 6, AvgLatencyMs: 291},
		{StrategyID: "fake_ts_up", Passed: 6, Total: 6, AvgLatencyMs: 310},
		{StrategyID: "fake_autottl_disorder", Passed: 6, Total: 6, AvgLatencyMs: 427},
		{StrategyID: "fake_badsum_disorder", Passed: 6, Total: 6, AvgLatencyMs: 437},
		{StrategyID: "fake_clone_md5", Passed: 6, Total: 6, AvgLatencyMs: 446},
		{StrategyID: "fake_seqack_disorder", Passed: 6, Total: 6, AvgLatencyMs: 491},
		{StrategyID: "fake_sochi_disorder", Passed: 6, Total: 6, AvgLatencyMs: 523},
		{StrategyID: "fakeddisorder_ts", Passed: 6, Total: 6, AvgLatencyMs: 568},
	}
	want := []string{"fake_seqack_disorder", "fake_sochi_disorder", "fakeddisorder_ts"}

	got := pickTopForClass(ClassYouTube, tied, "fake_ts_up", 3)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("pickTopForClass(ClassYouTube, tied) = %v, want %v", got, want)
	}

	rev := make([]ClassScore, len(tied))
	for i := range tied {
		rev[i] = tied[len(tied)-1-i]
	}
	gotRev := pickTopForClass(ClassYouTube, rev, "fake_ts_up", 3)
	if len(gotRev) != len(want) || gotRev[0] != want[0] || gotRev[1] != want[1] || gotRev[2] != want[2] {
		t.Fatalf("pickTopForClass(ClassYouTube, reversed) = %v, want %v", gotRev, want)
	}

	higherPass := []ClassScore{
		{StrategyID: "fake_sochi_disorder", Passed: 6, Total: 8, AvgLatencyMs: 120},
		{StrategyID: "fakedsplit_clean", Passed: 8, Total: 8, AvgLatencyMs: 350},
	}
	gotHigher := pickTopForClass(ClassYouTube, higherPass, "fake_ts_up", 2)
	if len(gotHigher) == 0 || gotHigher[0] != "fakedsplit_clean" {
		t.Fatalf("expected strictly higher Passed (fakedsplit_clean 8/8) to win #1, got %v", gotHigher)
	}

	// Verify LoadProfile auto-migrates legacy v1..v11 "ws-disorder" -> "disabled",
	// while preserving an explicit "ws-disorder" override saved at v12+.
	tmpDir := t.TempDir()
	oldPath := filepath.Join(tmpDir, "old.json")
	if err := os.WriteFile(oldPath, []byte(`{"synth_version":11,"youtube_ws_mode":"ws-disorder"}`), 0o644); err != nil {
		t.Fatalf("write old profile: %v", err)
	}
	if loaded := LoadProfile(oldPath); loaded.YouTubeWSMode != "disabled" {
		t.Fatalf("expected v11 ws-disorder profile to migrate to disabled, got %q", loaded.YouTubeWSMode)
	}
	newPath := filepath.Join(tmpDir, "new.json")
	if err := os.WriteFile(newPath, []byte(`{"synth_version":12,"youtube_ws_mode":"ws-disorder"}`), 0o644); err != nil {
		t.Fatalf("write new profile: %v", err)
	}
	if loaded := LoadProfile(newPath); loaded.YouTubeWSMode != "ws-disorder" {
		t.Fatalf("expected v12 explicit ws-disorder profile to stay ws-disorder, got %q", loaded.YouTubeWSMode)
	}
}

func TestDiscordBadsumTiePenaltyAndAutoMigration(t *testing.T) {
	// 1. Tie-breaking ranks clean strategies ahead of faster-ms fake_badsum_disorder on Discord & Cloudflare.
	tied := []ClassScore{
		{StrategyID: "fake_badsum_disorder", Passed: 4, Total: 4, AvgLatencyMs: 80},
		{StrategyID: "fake_sochi_disorder", Passed: 4, Total: 4, AvgLatencyMs: 140},
		{StrategyID: "fake_ts_up", Passed: 4, Total: 4, AvgLatencyMs: 160},
		{StrategyID: "seqovl_clean", Passed: 4, Total: 4, AvgLatencyMs: 60},
	}
	for _, cls := range []ServiceClass{ClassDiscord, ClassCloudflare} {
		got := pickTopForClass(cls, tied, "fake_ts_up", 4)
		if len(got) != 4 || got[0] != "fake_sochi_disorder" || got[1] != "fake_ts_up" || got[2] != "seqovl_clean" || got[3] != "fake_badsum_disorder" {
			t.Fatalf("pickTopForClass(%s, tied) = %v, want [fake_sochi_disorder fake_ts_up seqovl_clean fake_badsum_disorder]", cls, got)
		}
	}

	// 2. Strictly higher Passed still allows fake_badsum_disorder to win #1 unconditionally.
	higherPass := []ClassScore{
		{StrategyID: "fake_sochi_disorder", Passed: 3, Total: 4, AvgLatencyMs: 90},
		{StrategyID: "fake_badsum_disorder", Passed: 4, Total: 4, AvgLatencyMs: 190},
	}
	if got := pickTopForClass(ClassDiscord, higherPass, "fake_ts_up", 2); len(got) == 0 || got[0] != "fake_badsum_disorder" {
		t.Fatalf("expected strictly higher Passed fake_badsum_disorder (4/4) to win #1, got %v", got)
	}

	// 3. LoadProfile auto-promotes verified clean fallback ahead of fake_badsum_disorder once.
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "legacy.json")
	legacyJSON := `{"discord_strategy":"fake_badsum_disorder","fallback_strategies":{"discord":["fake_badsum_disorder","fake_sochi_disorder","fake_ts_up"]}}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy profile: %v", err)
	}
	loaded := LoadProfile(legacyPath)
	if loaded.DiscordStrategy != "fake_sochi_disorder" {
		t.Fatalf("expected DiscordStrategy promoted to fake_sochi_disorder, got %q", loaded.DiscordStrategy)
	}
	wantFB := []string{"fake_sochi_disorder", "fake_ts_up", "fake_badsum_disorder"}
	gotFB := loaded.FallbackStrategies[ClassDiscord]
	if len(gotFB) != len(wantFB) || gotFB[0] != wantFB[0] || gotFB[1] != wantFB[1] || gotFB[2] != wantFB[2] {
		t.Fatalf("unexpected reordered fallback list: got %v want %v", gotFB, wantFB)
	}
	if !loaded.DiscordBadsumMigrated {
		t.Fatalf("expected DiscordBadsumMigrated=true after LoadProfile")
	}

	// 4. Explicit manual choice saved after migration (discord_badsum_migrated=true) is respected.
	manualPath := filepath.Join(dir, "manual.json")
	manualJSON := `{"discord_strategy":"fake_badsum_disorder","discord_badsum_migrated":true,"fallback_strategies":{"discord":["fake_badsum_disorder","fake_sochi_disorder"]}}`
	if err := os.WriteFile(manualPath, []byte(manualJSON), 0o600); err != nil {
		t.Fatalf("write manual profile: %v", err)
	}
	manual := LoadProfile(manualPath)
	if manual.DiscordStrategy != "fake_badsum_disorder" {
		t.Fatalf("expected manual fake_badsum_disorder preserved when already migrated, got %q", manual.DiscordStrategy)
	}

	// 5. No clean verified fallback -> keep fake_badsum_disorder untouched (never guess untested strategy).
	solePath := filepath.Join(dir, "sole.json")
	soleJSON := `{"discord_strategy":"fake_badsum_disorder","fallback_strategies":{"discord":["fake_badsum_disorder"]}}`
	if err := os.WriteFile(solePath, []byte(soleJSON), 0o600); err != nil {
		t.Fatalf("write sole profile: %v", err)
	}
	sole := LoadProfile(solePath)
	if sole.DiscordStrategy != "fake_badsum_disorder" || sole.DiscordBadsumMigrated {
		t.Fatalf("expected sole fake_badsum_disorder untouched without setting migrated flag, got strat=%q migrated=%v", sole.DiscordStrategy, sole.DiscordBadsumMigrated)
	}

	// 6. NewManager persists the migrated profile to disk.
	mgrPath := filepath.Join(dir, "mgr-profile.json")
	if err := os.WriteFile(mgrPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write mgr profile: %v", err)
	}
	mgr := NewManager(dir, mgrPath)
	if mgr.Profile().DiscordStrategy != "fake_sochi_disorder" {
		t.Fatalf("expected NewManager profile promoted, got %q", mgr.Profile().DiscordStrategy)
	}
	raw, err := os.ReadFile(mgrPath)
	if err != nil {
		t.Fatalf("re-read migrated profile: %v", err)
	}
	var persisted Profile
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("unmarshal persisted profile: %v", err)
	}
	if persisted.DiscordStrategy != "fake_sochi_disorder" || !persisted.DiscordBadsumMigrated {
		t.Fatalf("expected persisted migration on disk, got strat=%q migrated=%v", persisted.DiscordStrategy, persisted.DiscordBadsumMigrated)
	}

	// 7. ISPProfileStore.Lookup promotes clean verified Discord fallback on cache hit.
	storePath := filepath.Join(dir, "isp.json")
	store := NewISPProfileStore(storePath)
	sig := NetworkSignature{Key: "eth-test", InterfaceName: "Ethernet"}
	if err := store.Save(sig, Profile{
		DiscordStrategy: "fake_badsum_disorder",
		FallbackStrategies: map[ServiceClass][]string{
			ClassDiscord: {"fake_badsum_disorder", "fake_sochi_disorder", "fake_ts_up"},
		},
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	ent, ok := store.Lookup(sig.Key)
	if !ok || ent.DiscordStrategy != "fake_sochi_disorder" {
		t.Fatalf("expected ISPProfileStore.Lookup promoted fake_sochi_disorder, got ok=%v strat=%q", ok, ent.DiscordStrategy)
	}
	entFB := ent.FallbackStrategies[ClassDiscord]
	if len(entFB) != 3 || entFB[0] != "fake_sochi_disorder" || entFB[2] != "fake_badsum_disorder" {
		t.Fatalf("unexpected ISPProfileStore reordered fallback list: %v", entFB)
	}
}

func TestBuildSynthesisTargetsAppendsLiveEUGGCNodesAndSkipsBlocked(t *testing.T) {
	ctx := context.Background()
	resolveMock := func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "rr3---sn-5go7yner.googlevideo.com":
			return []net.IP{net.IPv4(74, 125, 110, 168)}, nil
		case "rr1---sn-4g5e6nze.googlevideo.com":
			return nil, os.ErrNotExist
		case "rr2---sn-4g5e6nze.googlevideo.com":
			return []net.IP{net.IPv4(173, 194, 187, 199)}, nil
		default:
			return nil, os.ErrNotExist
		}
	}

	got := buildSynthesisTargets(ctx, nil, resolveMock)
	if len(got) != len(DefaultHealthTargets)+2 {
		t.Fatalf("expected %d synthesis targets (+2 EU GGC), got %d", len(DefaultHealthTargets)+2, len(got))
	}
	var found5go, found4g5 bool
	for _, tgt := range got[len(DefaultHealthTargets):] {
		if tgt.Class != ClassYouTube || tgt.Path != "/generate_204" {
			t.Errorf("unexpected extra EU GGC target metadata: %+v", tgt)
		}
		if tgt.Host == "rr3---sn-5go7yner.googlevideo.com" {
			found5go = true
		}
		if tgt.Host == "rr2---sn-4g5e6nze.googlevideo.com" {
			found4g5 = true
		}
	}
	if !found5go || !found4g5 {
		t.Fatalf("expected rr3---sn-5go7yner and fallback rr2---sn-4g5e6nze appended (5go=%v 4g5=%v)", found5go, found4g5)
	}

	gotBlocked := buildSynthesisTargets(ctx, []string{"sn-5go7yner"}, resolveMock)
	if len(gotBlocked) != len(DefaultHealthTargets)+1 || gotBlocked[len(gotBlocked)-1].Host != "rr2---sn-4g5e6nze.googlevideo.com" {
		t.Fatalf("expected sn-5go7yner skipped when blocked, got extra=%+v", gotBlocked[len(DefaultHealthTargets):])
	}

	gotFail := buildSynthesisTargets(ctx, nil, func(context.Context, string) ([]net.IP, error) {
		return nil, os.ErrNotExist
	})
	if len(gotFail) != len(DefaultHealthTargets) {
		t.Fatalf("expected DefaultHealthTargets unchanged when resolve fails, got %d vs %d", len(gotFail), len(DefaultHealthTargets))
	}
}

func TestCoexistFiltersIPSetAndPUBGExclusions(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	p.GamesStrategy = "direct_none"
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists(direct_none): %v", err)
	}
	exclDirect, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	for _, dom := range []string{"battleye.com", "battleye.b-cdn.net", "pubg.com", "playbattlegrounds.com", "krafton.com"} {
		if !strings.Contains(string(exclDirect), dom) {
			t.Errorf("direct_none kordon-ru-exclude.txt missing %q", dom)
		}
	}

	p.GamesStrategy = "fake_ts_up"
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists(fake_ts_up): %v", err)
	}
	exclBypass, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	for _, dom := range []string{"battleye.com", "battleye.b-cdn.net"} {
		if !strings.Contains(string(exclBypass), dom) {
			t.Errorf("bypass mode must still exclude anti-cheat %q", dom)
		}
	}
	for _, dom := range []string{"pubg.com", "playbattlegrounds.com", "krafton.com"} {
		if strings.Contains(string(exclBypass), dom) {
			t.Errorf("bypass mode should NOT exclude PUBG lobby domain %q", dom)
		}
	}

	// EnsureCoexistIPSet writes placeholder when empty, validated /32 & /128 when populated
	if err := EnsureCoexistIPSet(dir, nil); err != nil {
		t.Fatalf("EnsureCoexistIPSet(nil): %v", err)
	}
	emptySet, err := os.ReadFile(filepath.Join(dir, "lists", "ipset-exclude-coex.txt"))
	if err != nil || !strings.Contains(string(emptySet), "203.0.113.114/32") {
		t.Fatalf("expected placeholder IP in ipset-exclude-coex.txt, got %q err=%v", string(emptySet), err)
	}
	if err := EnsureCoexistIPSet(dir, []string{"130.49.189.21", "127.0.0.1", "evil.example", "2001:4860:4860::8888"}); err != nil {
		t.Fatalf("EnsureCoexistIPSet(populated): %v", err)
	}
	popSet, err := os.ReadFile(filepath.Join(dir, "lists", "ipset-exclude-coex.txt"))
	if err != nil {
		t.Fatalf("read ipset-exclude-coex.txt: %v", err)
	}
	if !strings.Contains(string(popSet), "130.49.189.21/32") || !strings.Contains(string(popSet), "2001:4860:4860::8888/128") ||
		strings.Contains(string(popSet), "127.0.0.1") || strings.Contains(string(popSet), "evil.example") {
		t.Fatalf("unexpected ipset-exclude-coex.txt contents: %q", string(popSet))
	}

	args := BuildWinwsArgsWithCoexist(dir, p, CoexistOptions{BoundIfIndex: 3, ExcludedServerIPs: []string{"130.49.189.21"}})
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--wf-raw-filter=(ifIdx == 3 and not loopback and ") {
		t.Fatalf("expected ifIdx == 3 and not loopback raw filter, got: %s", joined)
	}
	if !strings.Contains(joined, "ipset-exclude-coex.txt") {
		t.Fatalf("expected ipset-exclude-coex.txt in winws2 args")
	}

	probeArgs, _ := BuildProbeWinwsArgsWithIfIndex(dir, Catalog, 3)
	if !strings.Contains(strings.Join(probeArgs, " "), "--wf-raw-filter=(ifIdx == 3 and not loopback and ") {
		t.Fatalf("expected probe args to scope to ifIdx == 3")
	}

	dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
	if _, err := os.Stat(dllPath); err == nil {
		if err := gamefilter.CompileFilter(dllPath, BuildMainWinwsRawFilter(3)); err != nil {
			t.Fatalf("BuildMainWinwsRawFilter(3) failed WinDivert compile: %v", err)
		}
		if err := gamefilter.CompileFilter(dllPath, BuildProbeWinwsRawFilter(3)); err != nil {
			t.Fatalf("BuildProbeWinwsRawFilter(3) failed WinDivert compile: %v", err)
		}
	}
}

func TestProbe128KStallDetection(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		switch r.URL.Path {
		case "/ok128k":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 140*1024))
		case "/ok80k":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 80*1024))
		case "/stall20k":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 20*1024))
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(4 * time.Second)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	s := &Synthesizer{
		Resolver:         dns.NewResolver(),
		probeInsecureTLS: true,
	}
	ctx := context.Background()

	res128 := s.probeAttempt(ctx, HealthTarget{Class: ClassGeneral, Host: host, Port: port, Path: "/ok128k", Check32K: true, Check128K: true}, -1, nil)
	if !res128.OK || res128.BytesRead < 128*1024 {
		t.Fatalf("expected /ok128k to pass >=128KB, got %+v", res128)
	}

	res80 := s.probeAttempt(ctx, HealthTarget{Class: ClassCloudflare, Host: host, Port: port, Path: "/ok80k", Check32K: true, Check128K: true}, -1, nil)
	if !res80.OK || res80.BytesRead < 36*1024 {
		t.Fatalf("expected /ok80k clean EOF to pass, got %+v", res80)
	}

	resStall := s.probeAttempt(ctx, HealthTarget{Class: ClassGeneral, Host: host, Port: port, Path: "/stall20k", Check32K: true, Check128K: true}, -1, nil)
	if resStall.OK || !strings.Contains(resStall.Error, "stall") {
		t.Fatalf("expected /stall20k to fail with stall error, got %+v", resStall)
	}
}

func TestAllWinwsProfilesImportCoexIPSetExclude(t *testing.T) {
	dir := t.TempDir()
	p := DefaultProfile()
	p.YouTubeWSMode = "ws-disorder"
	p.DiscordVoiceMode = "boost"
	p.PinnedStrategies = map[string]string{"example.org": "fake_ts_up"}
	p.GamesStrategy = "fake_ts_up"
	p.ExcludeApps = []string{"foo.exe"}
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}

	args := BuildWinwsArgs(dir, p)
	// Split on --new into profile segments; skip templates and AppExcludeTCP/AppExcludeUDP.
	var segments [][]string
	var cur []string
	for _, a := range args {
		if a == "--new" {
			segments = append(segments, cur)
			cur = nil
			continue
		}
		cur = append(cur, a)
	}
	if len(cur) > 0 {
		segments = append(segments, cur)
	}

	seenTemplateH := false
	checked := 0
	for _, seg := range segments {
		name := ""
		hasImportI := false
		hasImportH := false
		for _, tok := range seg {
			if tok == "--template=h" {
				seenTemplateH = true
			}
			if strings.HasPrefix(tok, "--name=") {
				name = strings.TrimPrefix(tok, "--name=")
			}
			if tok == "--import=i" {
				hasImportI = true
			}
			if tok == "--import=h" {
				hasImportH = true
			}
		}
		if !seenTemplateH || name == "" || name == "AppExcludeTCP" || name == "AppExcludeUDP" {
			continue
		}
		checked++
		if !hasImportI && !hasImportH {
			t.Errorf("winws2 profile %q is missing --import=i / --import=h (bypasses ipset-exclude-coex.txt)", name)
		}
	}
	if checked < 8 {
		t.Fatalf("expected >=8 active winws2 profiles checked, got %d", checked)
	}
}

func TestSpotifyCDNExclusionsAndQUICDrop(t *testing.T) {
	if !(Profile{}).SpotifyUnlockEnabled() {
		t.Errorf("expected zero-value Profile{}.SpotifyUnlockEnabled()=true (opt-out default)")
	}
	def := DefaultProfile()
	if !def.SpotifyUnlockEnabled() {
		t.Errorf("expected DefaultProfile().SpotifyUnlockEnabled()=true")
	}

	contains := func(list []string, target string) bool {
		for _, v := range list {
			if v == target {
				return true
			}
		}
		return false
	}
	if !contains(EffectiveQUICDropDomains(def), "spotify.com") {
		t.Errorf("expected EffectiveQUICDropDomains to include spotify.com when enabled")
	}
	if !contains(EffectiveQUICDropDomains(def), "i.scdn.co") {
		t.Errorf("expected EffectiveQUICDropDomains to include i.scdn.co when enabled")
	}
	disabled := def
	disabled.SpotifyUnlockDisabled = true
	if contains(EffectiveQUICDropDomains(disabled), "spotify.com") {
		t.Errorf("expected EffectiveQUICDropDomains to omit spotify.com when SpotifyUnlockDisabled=true")
	}
	if contains(EffectiveQUICDropDomains(disabled), "i.scdn.co") {
		t.Errorf("expected EffectiveQUICDropDomains to omit i.scdn.co when SpotifyUnlockDisabled=true")
	}

	dir := t.TempDir()
	if err := EnsureUserLists(dir, def); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	exclRaw, err := os.ReadFile(filepath.Join(dir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	lines := make(map[string]bool)
	for _, ln := range strings.Split(string(exclRaw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && !strings.HasPrefix(ln, "#") {
			lines[ln] = true
		}
	}
	for _, dom := range []string{
		"scdn.co",
		"spotifycdn.com",
		"audio-ak-spotify-com.akamaized.net",
	} {
		if !lines[dom] {
			t.Errorf("kordon-ru-exclude.txt missing Spotify CDN exclusion %q", dom)
		}
	}
	if lines["spotify.com"] {
		t.Errorf("kordon-ru-exclude.txt must NOT contain spotify.com (16KB TSPU protection needed for SNI proxy)")
	}

	// Verify SpotifyCoversCDN profile emitted before GeneralDomainTLS with --hostlist-domains=i.scdn.co and --import=i
	argsOn := BuildWinwsArgs(dir, def)
	joinedOn := strings.Join(argsOn, " ")
	spIdx := strings.Index(joinedOn, "--name=SpotifyCoversCDN")
	genIdx := strings.Index(joinedOn, "--name=GeneralDomainTLS")
	if spIdx < 0 {
		t.Fatalf("expected --name=SpotifyCoversCDN when SpotifyUnlockEnabled=true")
	}
	if genIdx < 0 || spIdx >= genIdx {
		t.Fatalf("expected SpotifyCoversCDN (%d) before GeneralDomainTLS (%d)", spIdx, genIdx)
	}
	if !strings.Contains(joinedOn[spIdx:genIdx], "--hostlist-domains=i.scdn.co --import=i") {
		t.Fatalf("expected SpotifyCoversCDN to target i.scdn.co with --import=i, got: %s", joinedOn[spIdx:genIdx])
	}
	if strings.Contains(strings.Join(BuildWinwsArgs(dir, disabled), " "), "--name=SpotifyCoversCDN") {
		t.Fatalf("expected --name=SpotifyCoversCDN omitted when SpotifyUnlockDisabled=true")
	}

	// Even if every class strategy is Akamai-hostile, SpotifyCoversCDN must stay strictly Akamai-safe
	hostile := Profile{
		YouTubeStrategy:    "fake_seqack_disorder",
		DiscordStrategy:    "fake_ts_sferum",
		CloudflareStrategy: "fakeddisorder_ts",
		GamesStrategy:      "fake_syndata_disorder",
		GeneralStrategy:    "fakedsplit_clean",
		FallbackStrategies: map[ServiceClass][]string{
			ClassYouTube:    {"fake_seqack_disorder", "fakedsplit_clean", "fake_ts_sferum"},
			ClassDiscord:    {"fake_ts_sferum", "fakeddisorder_ts", "fake_syndata_disorder"},
			ClassCloudflare: {"fakeddisorder_ts", "fake_ts_sferum", "fakedsplit_clean"},
			ClassGames:      {"fake_syndata_disorder", "fake_seqack_disorder", "fakedsplit_clean"},
			ClassGeneral:    {"fakedsplit_clean", "fakeddisorder_ts", "fake_ts_sferum"},
		},
	}
	chain := buildSpotifyCoversChain(hostile)
	if len(chain) == 0 {
		t.Fatalf("expected non-empty Akamai-safe chain for i.scdn.co")
	}
	for _, id := range chain {
		if id == "direct_none" || !isAkamaiSafeStrategy(id) {
			t.Fatalf("buildSpotifyCoversChain returned unsafe/direct strategy %q (full=%v)", id, chain)
		}
	}
	hostileJoined := strings.Join(BuildWinwsArgs(dir, hostile), " ")
	hSpIdx := strings.Index(hostileJoined, "--name=SpotifyCoversCDN")
	if hSpIdx < 0 {
		t.Fatalf("expected SpotifyCoversCDN in hostile profile args")
	}
	hEnd := strings.Index(hostileJoined[hSpIdx:], "--new")
	seg := hostileJoined[hSpIdx : hSpIdx+hEnd]
	for _, bad := range []string{"multisplit:pos=1:seqovl", "fakedsplit", "fakeddisorder", "syndata"} {
		if strings.Contains(seg, bad) {
			t.Fatalf("SpotifyCoversCDN must not contain Akamai-hostile token %q, got: %s", bad, seg)
		}
	}
}

func TestProfileValidateAndNormalizeAndEnsureListsHardening(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Profile)
	}{
		{"unknown_youtube_strategy", func(p *Profile) { p.YouTubeStrategy = "no_such_strategy" }},
		{"direct_none_on_general", func(p *Profile) { p.GeneralStrategy = "direct_none" }},
		{"invalid_ws_mode", func(p *Profile) { p.YouTubeWSMode = "ws-bogus" }},
		{"invalid_voice_mode", func(p *Profile) { p.DiscordVoiceMode = "ultra" }},
		{"invalid_gamefilter_mode", func(p *Profile) { p.GameFilterMode = "chaos" }},
		{"invalid_coverage_mode", func(p *Profile) { p.CoverageMode = "everything" }},
		{"flag_injection_domain", func(p *Profile) { p.CustomDomains = []string{"--wf-tcp-out=80"} }},
		{"comma_injection_domain", func(p *Profile) { p.QUICDropDomains = []string{"a.com,b.com"} }},
		{"newline_injection_domain", func(p *Profile) { p.CustomDomains = []string{"a.com\n--new"} }},
		{"ipv4_slash0_exclude", func(p *Profile) { p.ExcludeDomains = []string{"0.0.0.0/0"} }},
		{"ipv4_slash7_exclude", func(p *Profile) { p.ExcludeDomains = []string{"10.0.0.0/7"} }},
		{"ipv6_slash0_exclude", func(p *Profile) { p.ExcludeDomains = []string{"::/0"} }},
		{"ipv6_slash16_exclude", func(p *Profile) { p.ExcludeDomains = []string{"2000::/16"} }},
		{"bad_tgbridge_port", func(p *Profile) { p.TGBridgePort = 80 }},
		{"bad_pin_domain", func(p *Profile) { p.PinnedStrategies = map[string]string{"bad,host.com": "fake_ts_up"} }},
		{"bad_cluster_id", func(p *Profile) { p.BlockedYTClusters = []string{"googlevideo.com"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultProfile()
			tc.mutate(&p)
			if err := p.ValidateAndNormalize(); err == nil {
				t.Fatalf("%s: expected validation error, got nil", tc.name)
			}
		})
	}

	// Defense-in-depth: even if tampered JSON bypasses ValidateAndNormalize, EnsureUserLists drops bad entries.
	dir := t.TempDir()
	tampered := DefaultProfile()
	tampered.CustomDomains = []string{"good.example.com", "--evil", "bad\nline.com"}
	tampered.ExcludeDomains = []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/16", "198.51.100.0/24", "safe.example.org"}
	if err := EnsureUserLists(dir, tampered); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	genRaw, _ := os.ReadFile(filepath.Join(dir, "lists", "list-general-user.txt"))
	if !strings.Contains(string(genRaw), "good.example.com") || strings.Contains(string(genRaw), "--evil") || strings.Contains(string(genRaw), "bad\nline.com") {
		t.Fatalf("list-general-user.txt did not sanitize properly: %q", string(genRaw))
	}
	ipRaw, _ := os.ReadFile(filepath.Join(dir, "lists", "ipset-exclude-user.txt"))
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/16"} {
		if strings.Contains(string(ipRaw), bad) {
			t.Fatalf("ipset-exclude-user.txt leaked broad CIDR %q: %q", bad, string(ipRaw))
		}
	}
	if !strings.Contains(string(ipRaw), "198.51.100.0/24") {
		t.Fatalf("ipset-exclude-user.txt dropped valid CIDR 198.51.100.0/24: %q", string(ipRaw))
	}
	exRaw, _ := os.ReadFile(filepath.Join(dir, "lists", "list-exclude-user.txt"))
	if !strings.Contains(string(exRaw), "safe.example.org") {
		t.Fatalf("list-exclude-user.txt missing valid domain: %q", string(exRaw))
	}
}

func TestDefaultGoogleVideoQUICDrop(t *testing.T) {
	def := DefaultProfile()
	if def.YouTubeQUICDrop {
		t.Fatalf("expected DefaultProfile().YouTubeQUICDrop to be false")
	}
	doms := EffectiveQUICDropDomains(def)
	hasGV := false
	hasYT := false
	for _, d := range doms {
		if d == "googlevideo.com" {
			hasGV = true
		}
		if d == "youtube.com" {
			hasYT = true
		}
	}
	if !hasGV {
		t.Fatalf("expected googlevideo.com in EffectiveQUICDropDomains(DefaultProfile()), got %v", doms)
	}
	if hasYT {
		t.Fatalf("expected youtube.com NOT in EffectiveQUICDropDomains(DefaultProfile()) when YouTubeQUICDrop=false, got %v", doms)
	}

	dir := t.TempDir()
	if err := EnsureUserLists(dir, def); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	joined := strings.Join(BuildWinwsArgs(dir, def), " ")
	idx := strings.Index(joined, "--name=MetaAndAIQUICFallback")
	if idx < 0 {
		t.Fatalf("missing MetaAndAIQUICFallback block in args")
	}
	end := strings.Index(joined[idx:], "--new")
	block := joined[idx : idx+end]
	if !strings.Contains(block, "googlevideo.com") {
		t.Fatalf("MetaAndAIQUICFallback missing googlevideo.com: %s", block)
	}
	if strings.Contains(block, "youtube.com") {
		t.Fatalf("MetaAndAIQUICFallback should keep youtube.com on HTTP/3 when YouTubeQUICDrop=false: %s", block)
	}
	router := BuildRouterExport(def)
	if !strings.Contains(router.Config, "--filter-udp=443 --hostlist-domains=instagram.com,cdninstagram.com,fbcdn.net,facebook.com,x.com,twitter.com,discord.com,googlevideo.com") {
		t.Fatalf("router export missing default googlevideo.com QUIC drop: %s", router.Config)
	}
}

func TestPickTopForClassOrthogonalDiversity(t *testing.T) {
	// Case 1: ClassGeneral all tied 4/4 -> skip redundant tcp_ts duplicates for clone and tcpseg_md5.
	tied := []ClassScore{
		{StrategyID: "fake_ts_up", Passed: 4, Total: 4, AvgLatencyMs: 80},
		{StrategyID: "fake_ts_sferum", Passed: 4, Total: 4, AvgLatencyMs: 90},
		{StrategyID: "fakeddisorder_ts", Passed: 4, Total: 4, AvgLatencyMs: 95},
		{StrategyID: "fake_clone_md5", Passed: 4, Total: 4, AvgLatencyMs: 110},
		{StrategyID: "fake_tcpseg_md5", Passed: 4, Total: 4, AvgLatencyMs: 120},
	}
	got1 := pickTopForClass(ClassGeneral, tied, "fake_ts_up", 3)
	want1 := []string{"fake_ts_up", "fake_clone_md5", "fake_tcpseg_md5"}
	if strings.Join(got1, ",") != strings.Join(want1, ",") {
		t.Fatalf("Case 1 got %v, want %v", got1, want1)
	}

	// Case 2: Cross-bucket deduplication (5/5 winner keeps slot #1; 4/5 bucket skips same tcp_ts family).
	cross := []ClassScore{
		{StrategyID: "fake_ts_up", Passed: 5, Total: 5, AvgLatencyMs: 100},
		{StrategyID: "fake_ts_sferum", Passed: 4, Total: 5, AvgLatencyMs: 70},
		{StrategyID: "fake_clone_md5", Passed: 4, Total: 5, AvgLatencyMs: 100},
		{StrategyID: "fake_sochi_disorder", Passed: 4, Total: 5, AvgLatencyMs: 110},
	}
	got2 := pickTopForClass(ClassGeneral, cross, "fake_ts_up", 3)
	want2 := []string{"fake_ts_up", "fake_clone_md5", "fake_sochi_disorder"}
	if strings.Join(got2, ",") != strings.Join(want2, ",") {
		t.Fatalf("Case 2 got %v, want %v", got2, want2)
	}

	// Case 3: When only same-family strategies passed, Pass 2 still fills all 3 slots and skips 0/4.
	sameFam := []ClassScore{
		{StrategyID: "fake_ts_up", Passed: 4, Total: 4, AvgLatencyMs: 80},
		{StrategyID: "fake_ts_sferum", Passed: 4, Total: 4, AvgLatencyMs: 90},
		{StrategyID: "fakeddisorder_ts", Passed: 4, Total: 4, AvgLatencyMs: 95},
		{StrategyID: "fake_clone_autottl", Passed: 0, Total: 4, AvgLatencyMs: 10},
	}
	got3 := pickTopForClass(ClassGeneral, sameFam, "fake_ts_up", 3)
	want3 := []string{"fake_ts_up", "fake_ts_sferum", "fakeddisorder_ts"}
	if strings.Join(got3, ",") != strings.Join(want3, ",") {
		t.Fatalf("Case 3 got %v, want %v", got3, want3)
	}
}

func TestGeneralHopIndependentTierAutoTTLAndPinterestExclude(t *testing.T) {
	// 1. No catalog strategy may use unsafe ip_ttl=6/ip6_ttl=6 or ip_autottl=-2,3-20;
	// AutoTTL strategies must use ip_autottl=-2,1-20:ip_ttl=2:ip6_autottl=-2,1-20:ip6_ttl=2.
	foundAutoTTL := 0
	for _, spec := range Catalog {
		allArgs := strings.Join(append(append(append([]string{}, spec.PreArgs...), spec.TLSArgs...), append(spec.HTTPArgs, spec.YTArgs...)...), " ")
		for _, bad := range []string{":ip_ttl=6", ":ip6_ttl=6", "ip_autottl=-2,3-20"} {
			if strings.Contains(allArgs, bad) {
				t.Errorf("strategy %s contains unsafe TTL token %q", spec.ID, bad)
			}
		}
		if spec.ID == "fake_autottl_disorder" || spec.ID == "fake_clone_autottl" {
			foundAutoTTL++
			want := "ip_autottl=-2,1-20:ip_ttl=2:ip6_autottl=-2,1-20:ip6_ttl=2"
			if !strings.Contains(strings.Join(spec.TLSArgs, " "), want) ||
				!strings.Contains(strings.Join(spec.HTTPArgs, " "), want) ||
				!strings.Contains(strings.Join(spec.YTArgs, " "), want) {
				t.Errorf("strategy %s missing safe TTL floor %q", spec.ID, want)
			}
		}
	}
	if foundAutoTTL != 2 {
		t.Fatalf("expected 2 AutoTTL strategies verified, got %d", foundAutoTTL)
	}

	// 2. ClassGeneral ranks Tier-0 hop-independent strategies ahead of AutoTTL (Tier 1) and badsum/rst (Tier 2) on ties,
	// while strictly higher Passed still wins #1 unconditionally.
	tied := []ClassScore{
		{StrategyID: "fake_autottl_disorder", Passed: 5, Total: 5, AvgLatencyMs: 60},
		{StrategyID: "fake_clone_autottl", Passed: 5, Total: 5, AvgLatencyMs: 65},
		{StrategyID: "fake_badsum_disorder", Passed: 5, Total: 5, AvgLatencyMs: 40},
		{StrategyID: "fake_rst_disorder", Passed: 5, Total: 5, AvgLatencyMs: 45},
		{StrategyID: "fake_sochi_disorder", Passed: 5, Total: 5, AvgLatencyMs: 120},
		{StrategyID: "fake_ts_up", Passed: 5, Total: 5, AvgLatencyMs: 140},
	}
	gotTie := pickTopForClass(ClassGeneral, tied, "fake_ts_up", 3)
	if len(gotTie) != 3 || gotTie[0] != "fake_sochi_disorder" || gotTie[1] != "fake_ts_up" || gotTie[2] != "fake_autottl_disorder" {
		t.Fatalf("unexpected ClassGeneral tie ranking: got %v, want [fake_sochi_disorder fake_ts_up fake_autottl_disorder]", gotTie)
	}
	higherAuto := []ClassScore{
		{StrategyID: "fake_sochi_disorder", Passed: 4, Total: 5, AvgLatencyMs: 80},
		{StrategyID: "fake_autottl_disorder", Passed: 5, Total: 5, AvgLatencyMs: 150},
	}
	if got := pickWinnerForClass(ClassGeneral, higherAuto, "fake_ts_up"); got != "fake_autottl_disorder" {
		t.Fatalf("expected strictly higher Passed (fake_autottl_disorder 5/5) to win #1, got %s", got)
	}

	// 3. LoadProfile + NewManager auto-migrate saved fake_autottl_disorder to verified Tier-0 fallback and persist flag.
	tmpDir := t.TempDir()
	profPath := filepath.Join(tmpDir, "kordon-profile.json")
	raw := `{"general_strategy":"fake_autottl_disorder","fallback_strategies":{"general":["fake_autottl_disorder","fake_sochi_disorder","fake_ts_up"]}}`
	if err := os.WriteFile(profPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	loaded := LoadProfile(profPath)
	if loaded.GeneralStrategy != "fake_sochi_disorder" || !loaded.GeneralAutoTTLMigrated {
		t.Fatalf("expected LoadProfile migration to fake_sochi_disorder with flag=true, got strat=%q flag=%v", loaded.GeneralStrategy, loaded.GeneralAutoTTLMigrated)
	}
	if strings.Join(loaded.FallbackStrategies[ClassGeneral], ",") != "fake_sochi_disorder,fake_ts_up,fake_autottl_disorder" {
		t.Fatalf("unexpected migrated general fallbacks: %v", loaded.FallbackStrategies[ClassGeneral])
	}
	mgr := NewManager(tmpDir, profPath)
	persisted := LoadProfile(profPath)
	if mgr.Profile().GeneralStrategy != "fake_sochi_disorder" || persisted.GeneralStrategy != "fake_sochi_disorder" || !persisted.GeneralAutoTTLMigrated {
		t.Fatalf("expected NewManager to persist migrated general strategy, got mgr=%q persisted=%q flag=%v",
			mgr.Profile().GeneralStrategy, persisted.GeneralStrategy, persisted.GeneralAutoTTLMigrated)
	}

	// Sole fake_autottl_disorder without Tier-0 fake fallback must stay untouched and NOT mark migrated.
	solePath := filepath.Join(tmpDir, "sole.json")
	if err := os.WriteFile(solePath, []byte(`{"general_strategy":"fake_autottl_disorder","fallback_strategies":{"general":["fake_autottl_disorder","seqovl_clean","fake_badsum_disorder"]}}`), 0o644); err != nil {
		t.Fatalf("write sole profile: %v", err)
	}
	sole := LoadProfile(solePath)
	if sole.GeneralStrategy != "fake_autottl_disorder" || sole.GeneralAutoTTLMigrated {
		t.Fatalf("expected sole fake_autottl_disorder untouched with flag=false, got strat=%q flag=%v", sole.GeneralStrategy, sole.GeneralAutoTTLMigrated)
	}

	// Explicit user choice after GeneralAutoTTLMigrated=true must be respected.
	manualPath := filepath.Join(tmpDir, "manual.json")
	if err := os.WriteFile(manualPath, []byte(`{"general_strategy":"fake_autottl_disorder","general_autottl_migrated":true,"fallback_strategies":{"general":["fake_autottl_disorder","fake_sochi_disorder"]}}`), 0o644); err != nil {
		t.Fatalf("write manual profile: %v", err)
	}
	manual := LoadProfile(manualPath)
	if manual.GeneralStrategy != "fake_autottl_disorder" || !manual.GeneralAutoTTLMigrated {
		t.Fatalf("expected explicit user choice respected after migration flag, got strat=%q flag=%v", manual.GeneralStrategy, manual.GeneralAutoTTLMigrated)
	}

	// 4. ISPProfileStore.Lookup migrates cached fake_autottl_disorder cleanly.
	storePath := filepath.Join(tmpDir, "isp.json")
	store := NewISPProfileStore(storePath)
	pISP := DefaultProfile()
	pISP.GeneralStrategy = "fake_autottl_disorder"
	pISP.FallbackStrategies[ClassGeneral] = []string{"fake_autottl_disorder", "fake_sochi_disorder", "fake_ts_up"}
	if err := store.Save(NetworkSignature{Key: "eth-test", InterfaceName: "Ethernet"}, pISP); err != nil {
		t.Fatalf("save ISP store: %v", err)
	}
	ent, ok := store.Lookup("eth-test")
	if !ok || ent.GeneralStrategy != "fake_sochi_disorder" {
		t.Fatalf("expected ISPProfileStore.Lookup migration to fake_sochi_disorder, got ok=%v strat=%q", ok, ent.GeneralStrategy)
	}

	// 5. EnsureUserLists excludes unblocked Pinterest Akamai/Fastly domains.
	engDir := t.TempDir()
	if err := EnsureUserLists(engDir, DefaultProfile()); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	ruExcl, err := os.ReadFile(filepath.Join(engDir, "lists", "kordon-ru-exclude.txt"))
	if err != nil {
		t.Fatalf("read kordon-ru-exclude.txt: %v", err)
	}
	ruText := string(ruExcl)
	for _, dom := range []string{"pinterest.com", "pinimg.com", "pinterest.net"} {
		if !strings.Contains(ruText, "\n"+dom+"\n") {
			t.Errorf("kordon-ru-exclude.txt missing %q", dom)
		}
	}

	// 6. kordon-brain.lua handles incoming TH_RST BEFORE orchestrate(ctx, desync) and stores kcirc.max_strat = max_strat.
	luaBytes, err := os.ReadFile(filepath.Join("..", "..", "engine", "lua", "kordon-brain.lua"))
	if err != nil {
		t.Fatalf("read kordon-brain.lua: %v", err)
	}
	luaText := string(luaBytes)
	circStart := strings.Index(luaText, "function kordon_circular(")
	if circStart < 0 {
		t.Fatalf("kordon_circular not found in kordon-brain.lua")
	}
	circBody := luaText[circStart:]
	rstIdx := strings.Index(circBody, "kcirc.max_strat")
	orchIdx := strings.Index(circBody, "orchestrate(ctx, desync)")
	if rstIdx < 0 || orchIdx < 0 || rstIdx >= orchIdx {
		t.Fatalf("expected incoming TH_RST handler referencing kcirc.max_strat BEFORE orchestrate(ctx, desync) (rst=%d orch=%d)", rstIdx, orchIdx)
	}
	if !strings.Contains(circBody, "kcirc.max_strat = max_strat") {
		t.Fatalf("expected kordon_circular to persist kcirc.max_strat = max_strat")
	}
}
