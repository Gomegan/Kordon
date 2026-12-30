package l3engine

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

var (
	cfCIDRsOnce sync.Once
	cfCIDRsList []*net.IPNet
)

// RouterExport holds a ready-to-paste zapret2 (nfqws2) configuration for OpenWrt / Keenetic (Entware)
// generated directly from the user's synthesized per-service Kordon profile.
type RouterExport struct {
	Summary string `json:"summary"`
	Config  string `json:"config"`
}

// posixShellSingleQuote escapes s for safe embedding inside POSIX single-quoted shell arguments.
func posixShellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// IsCloudflareIP reports whether ip falls within official Cloudflare IPv4 or IPv6 CIDR ranges.
func IsCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	cfCIDRsOnce.Do(func() {
		for _, line := range strings.Split(cloudflareIPSet, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, cidr, err := net.ParseCIDR(line); err == nil && cidr != nil {
				cfCIDRsList = append(cfCIDRsList, cidr)
			}
		}
	})
	for _, cidr := range cfCIDRsList {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// translateArgForRouter replaces Kordon-only custom blobs and Lua helpers with stock nfqws2 built-ins.
func translateArgForRouter(arg string) (string, bool) {
	if strings.HasPrefix(arg, "--lua-desync=tls_client_hello_clone:") {
		return "", false
	}
	out := arg
	replacements := [][2]string{
		{"blob=zero4", "blob=0x00000000"},
		{"blob=tls_sochi_park", "blob=fake_default_tls"},
		{"blob=tls_sferum", "blob=fake_default_tls"},
		{"blob=tls_google3", "blob=fake_default_tls"},
		{"blob=tls_google2", "blob=fake_default_tls"},
		{"blob=tls_google", "blob=fake_default_tls"},
		{"blob=tls_4pda", "blob=fake_default_tls"},
		{"blob=kclone", "blob=fake_default_tls"},
		{"seqovl_pattern=tls_google3", "seqovl_pattern=fake_default_tls"},
		{"seqovl_pattern=tls_google2", "seqovl_pattern=fake_default_tls"},
		{"seqovl_pattern=tls_google", "seqovl_pattern=fake_default_tls"},
		{"seqovl_pattern=tls_sferum", "seqovl_pattern=fake_default_tls"},
		{"seqovl_pattern=tls_4pda", "seqovl_pattern=fake_default_tls"},
		{"blob=stun2", "blob=fake_default_quic"},
		{"blob=stun", "blob=fake_default_quic"},
	}
	for _, r := range replacements {
		out = strings.ReplaceAll(out, r[0], r[1])
	}
	return out, true
}

func writeRouterSpecArgs(b *strings.Builder, preArgs, httpArgs, mainArgs []string) {
	if len(preArgs) > 0 {
		b.WriteString("--payload=empty\n")
		for _, arg := range preArgs {
			if tr, ok := translateArgForRouter(arg); ok {
				b.WriteString(tr + "\n")
			}
		}
	}
	if len(httpArgs) > 0 {
		b.WriteString("--payload=http_req\n")
		for _, arg := range httpArgs {
			if tr, ok := translateArgForRouter(arg); ok {
				b.WriteString(tr + "\n")
			}
		}
	}
	b.WriteString("--payload=tls_client_hello\n")
	for _, arg := range mainArgs {
		if tr, ok := translateArgForRouter(arg); ok {
			b.WriteString(tr + "\n")
		}
	}
}

// BuildRouterExport translates Kordon's synthesized Windows winws2 Profile into a clean Linux nfqws2
// NFQWS2_OPT configuration compatible with OpenWrt and Keenetic (Entware) zapret2 installations.
func BuildRouterExport(p Profile) RouterExport {
	ytSpec := FindStrategy(p.YouTubeStrategy)
	dcSpec := FindStrategy(p.DiscordStrategy)
	cfID := p.CloudflareStrategy
	if cfID == "" {
		cfID = p.GeneralStrategy
	}
	cfSpec := FindStrategy(cfID)
	genSpec := FindStrategy(p.GeneralStrategy)

	var b strings.Builder
	b.WriteString("# =====================================================================\n")
	b.WriteString("# Kordon -> zapret2 (nfqws2) для роутера OpenWrt / Keenetic (Entware)\n")
	fmt.Fprintf(&b, "# Профиль: YT=%s | Discord=%s | CF=%s | General=%s\n",
		ytSpec.ID, dcSpec.ID, cfSpec.ID, genSpec.ID)
	b.WriteString("# Вставьте блок NFQWS2_OPT в /opt/zapret2/config (или /opt/etc/zapret2/config)\n")
	b.WriteString("# и перезапустите службу: /etc/init.d/zapret2 restart\n")
	b.WriteString("# =====================================================================\n\n")
	b.WriteString("NFQWS2_ENABLE=1\n")
	b.WriteString("NFQWS2_PORTS_TCP=80,443,2053,2083,2087,2096,8443\n")
	b.WriteString("NFQWS2_PORTS_UDP=443,19294-19344,50000-50100\n\n")
	b.WriteString("NFQWS2_OPT=\"\n")

	// 1. Discord Voice UDP
	b.WriteString("# 1. Discord Voice UDP\n")
	b.WriteString("--filter-udp=19294-19344,50000-50100 --filter-l7=discord,stun --out-range=-n4\n")
	b.WriteString("--payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_udp:repeats=6\n")
	b.WriteString("--new\n")

	// 2. Discord TCP & Media
	b.WriteString("# 2. Discord (чаты, аватарки, файлы)\n")
	b.WriteString("--filter-tcp=443,2053,2083,2087,2096,8443\n")
	b.WriteString("--hostlist-domains=discord.com,discord.gg,discordapp.com,discordapp.net,discord.media,discordcdn.com\n")
	writeRouterSpecArgs(&b, dcSpec.PreArgs, dcSpec.HTTPArgs, dcSpec.TLSArgs)
	b.WriteString("--new\n")

	// 3. YouTube & GoogleVideo
	b.WriteString("# 3. YouTube / GoogleVideo\n")
	b.WriteString("--filter-tcp=443 --hostlist-domains=youtube.com,googlevideo.com,ytimg.com,youtu.be,ggpht.com\n")
	writeRouterSpecArgs(&b, ytSpec.PreArgs, ytSpec.HTTPArgs, ytSpec.YTArgs)
	b.WriteString("--new\n")

	// 4. QUIC -> TCP instant fallback for Instagram / X / Discord / AI (and Roblox when Games bypass is active)
	b.WriteString("# 4. Отключение медленного QUIC (принудительный быстрый TCP)\n")
	quicDoms := "instagram.com,cdninstagram.com,fbcdn.net,facebook.com,x.com,twitter.com,discord.com,googlevideo.com"
	if p.GamesStrategy != "direct_none" {
		quicDoms += ",roblox.com,rbxcdn.com"
	}
	b.WriteString("--filter-udp=443 --hostlist-domains=" + quicDoms + "\n")
	b.WriteString("--payload=quic_initial --lua-desync=drop\n")
	b.WriteString("--new\n")

	// 5. Cloudflare CDN (16-20 KB zone)
	b.WriteString("# 5. Cloudflare CDN (X.com, 16-20 КБ)\n")
	b.WriteString("--filter-tcp=80,443,2053,2083,2087,2096,8443 --hostlist-domains=x.com,twitter.com,cloudflare.com,cdnjs.cloudflare.com\n")
	writeRouterSpecArgs(&b, cfSpec.PreArgs, cfSpec.HTTPArgs, cfSpec.TLSArgs)
	b.WriteString("--new\n")

	// 5a. Spotify covers CDN (Akamai-safe chain) when Spotify unlock is enabled.
	if p.SpotifyUnlockEnabled() {
		spChain := buildSpotifyCoversChain(p)
		spSpec := FindStrategy(spChain[0])
		b.WriteString("# 5a. Spotify обложки CDN (строго Akamai-безопасная стратегия)\n")
		b.WriteString("--filter-tcp=443,8443 --hostlist-domains=i.scdn.co\n")
		writeRouterSpecArgs(&b, spSpec.PreArgs, nil, spSpec.TLSArgs)
		b.WriteString("--new\n")
	}

	// 5b. Roblox CDN (Akamai-safe guard) & Games Signaling when Games bypass is active
	if p.GamesStrategy != "direct_none" {
		rbxChain := buildRobloxCDNChain(p)
		rbxSpec := FindStrategy(rbxChain[0])
		b.WriteString("# 5b. Roblox CDN / Картинки (строго Akamai-безопасная стратегия)\n")
		b.WriteString("--filter-tcp=80,443,8443 --hostlist-domains=rbxcdn.com\n")
		writeRouterSpecArgs(&b, rbxSpec.PreArgs, rbxSpec.HTTPArgs, rbxSpec.TLSArgs)
		b.WriteString("--new\n")

		gmSpec := FindStrategy(p.GamesStrategy)
		if len(gmSpec.TLSArgs) > 0 {
			b.WriteString("# 5c. Игры (Roblox / Epic / Fortnite)\n")
			b.WriteString("--filter-tcp=80,443,8443 --hostlist-domains=roblox.com,epicgames.com,epicgames.dev,fortnite.com\n")
			writeRouterSpecArgs(&b, gmSpec.PreArgs, gmSpec.HTTPArgs, gmSpec.TLSArgs)
			b.WriteString("--new\n")
		}
	}

	// 6. General foreign HTTPS
	b.WriteString("# 6. Остальные заблокированные сайты (Instagram, Wintun и др.)\n")
	generalExcl := "ru,su,xn--p1ai,vk.com,yandex.net,yastatic.net,steamcontent.com,steampipe.akamaized.net"
	if p.GamesStrategy == "direct_none" {
		generalExcl += ",roblox.com,rbxcdn.com"
	}
	b.WriteString("--filter-tcp=80,443,8443 --hostlist-exclude-domains=" + generalExcl + "\n")
	writeRouterSpecArgs(&b, genSpec.PreArgs, genSpec.HTTPArgs, genSpec.TLSArgs)
	b.WriteString("\"\n")

	summary := fmt.Sprintf("Экспорт nfqws2 (OpenWrt / Keenetic): YT=%s · Discord=%s · CF=%s · General=%s",
		ytSpec.ID, dcSpec.ID, cfSpec.ID, genSpec.ID)
	return RouterExport{
		Summary: summary,
		Config:  b.String(),
	}
}
