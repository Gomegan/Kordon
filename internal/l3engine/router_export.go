package l3engine

import (
	"fmt"
	"net"
	"strings"
)

// RouterExport holds a ready-to-paste zapret2 (nfqws2) configuration for OpenWrt / Keenetic (Entware)
// generated directly from the user's synthesized per-service Kordon profile.
type RouterExport struct {
	Summary string `json:"summary"`
	Config  string `json:"config"`
}

// IsCloudflareIP reports whether ip falls within official Cloudflare IPv4 or IPv6 CIDR ranges.
func IsCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, line := range strings.Split(cloudflareIPSet, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, cidr, err := net.ParseCIDR(line); err == nil && cidr.Contains(ip) {
			return true
		}
	}
	return false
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
	b.WriteString("--payload=tls_client_hello\n")
	for _, arg := range dcSpec.TLSArgs {
		b.WriteString(arg + "\n")
	}
	b.WriteString("--new\n")

	// 3. YouTube & GoogleVideo
	b.WriteString("# 3. YouTube / GoogleVideo\n")
	b.WriteString("--filter-tcp=443 --hostlist-domains=youtube.com,googlevideo.com,ytimg.com,youtu.be,ggpht.com\n")
	b.WriteString("--payload=tls_client_hello\n")
	for _, arg := range ytSpec.YTArgs {
		b.WriteString(arg + "\n")
	}
	b.WriteString("--new\n")

	// 4. QUIC -> TCP instant fallback for Instagram / X / Discord / AI
	b.WriteString("# 4. Отключение медленного QUIC (принудительный быстрый TCP)\n")
	b.WriteString("--filter-udp=443 --hostlist-domains=instagram.com,cdninstagram.com,fbcdn.net,facebook.com,x.com,twitter.com,discord.com\n")
	b.WriteString("--payload=quic_initial --lua-desync=drop\n")
	b.WriteString("--new\n")

	// 5. Cloudflare CDN (16-20 KB zone)
	b.WriteString("# 5. Cloudflare CDN (X.com, 16-20 КБ)\n")
	b.WriteString("--filter-tcp=80,443,2053,2083,2087,2096,8443 --hostlist-domains=x.com,twitter.com,cloudflare.com,cdnjs.cloudflare.com\n")
	b.WriteString("--payload=tls_client_hello\n")
	for _, arg := range cfSpec.TLSArgs {
		b.WriteString(arg + "\n")
	}
	b.WriteString("--new\n")

	// 6. General foreign HTTPS
	b.WriteString("# 6. Остальные заблокированные сайты (Instagram, Wintun и др.)\n")
	b.WriteString("--filter-tcp=80,443,8443 --hostlist-exclude-domains=ru,su,xn--p1ai,vk.com,yandex.net,yastatic.net,steamcontent.com,steampipe.akamaized.net\n")
	b.WriteString("--payload=tls_client_hello\n")
	for _, arg := range genSpec.TLSArgs {
		b.WriteString(arg + "\n")
	}
	b.WriteString("\"\n")

	summary := fmt.Sprintf("Экспорт nfqws2 (OpenWrt / Keenetic): YT=%s · Discord=%s · CF=%s · General=%s",
		ytSpec.ID, dcSpec.ID, cfSpec.ID, genSpec.ID)
	return RouterExport{
		Summary: summary,
		Config:  b.String(),
	}
}
