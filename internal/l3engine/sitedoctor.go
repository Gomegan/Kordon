package l3engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

// SiteDiagnosis is the structured result of Kordon's 1-Click Site Doctor probe.
type SiteDiagnosis struct {
	Host           string `json:"host"`
	ResolvedIP     string `json:"resolved_ip,omitempty"`
	SystemIP       string `json:"system_ip,omitempty"`
	DNSPoisoned    bool   `json:"dns_poisoned,omitempty"`
	NRPTConflict   string `json:"nrpt_conflict,omitempty"`
	DNSSource      string `json:"dns_source,omitempty"`
	Verdict        string `json:"verdict"` // "OK", "STALL_16KB", "TLS_DPI_BLOCK", "GEO_BLOCK", "IP_BLACKHOLE", "DNS_FAIL", "DNS_NRPT_CONFLICT"
	Summary        string `json:"summary"`
	Recommendation string `json:"recommendation"`
	SuggestedAct   string `json:"suggested_action"` // "none", "add_custom", "add_exclude", "add_quic_drop", "resynthesize", "proxy_needed"
	TCPMs          int64  `json:"tcp_ms"`
	TLSMs          int64  `json:"tls_ms"`
	TotalMs        int64  `json:"total_ms"`
	BytesRead      int    `json:"bytes_read"`
	HTTPStatus     string `json:"http_status,omitempty"`
	Error          string `json:"error,omitempty"`
	InCustom       bool   `json:"in_custom"`
	InExclude      bool   `json:"in_exclude"`
	InQUICDrop     bool   `json:"in_quic_drop"`
}

// NormalizeHostInput extracts a clean lowercase hostname from either a raw domain or full URL.
func NormalizeHostInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "" || !strings.Contains(h, ".") || strings.ContainsAny(h, " \t\r\n/\\") {
		return ""
	}
	return h
}

// NormalizeExcludeEntry accepts a valid hostname/URL, IPv4/IPv6 address, or IPv4/IPv6 CIDR prefix.
func NormalizeExcludeEntry(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil {
		return ipNet.String()
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return NormalizeHostInput(s)
}

func isHostInDomainList(host string, domains []string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	for _, raw := range domains {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true
		}
	}
	return false
}

// DiagnoseSite performs a 4-stage live network diagnosis (DNS -> TCP SYN -> TLS Handshake -> >36KB HTTP read)
// through the active Kordon L3/L4 engine to tell the user exactly WHY a site is failing and how to fix it in 1 click.
func isPublicSiteDiagIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 ||
			(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) ||
			v4[0] >= 240 {
			return false
		}
	}
	return true
}

func DiagnoseSite(ctx context.Context, resolver *dns.Resolver, prof Profile, rawInput string) SiteDiagnosis {
	host := NormalizeHostInput(rawInput)
	diag := SiteDiagnosis{Host: host}
	if host == "" {
		diag.Verdict = "DNS_FAIL"
		diag.Summary = "Некорректный адрес сайта"
		diag.Recommendation = "Введите домен или ссылку, например: twitch.tv или https://example.com"
		diag.SuggestedAct = "none"
		return diag
	}

	for _, d := range prof.CustomDomains {
		if strings.EqualFold(strings.TrimSpace(d), host) {
			diag.InCustom = true
			break
		}
	}
	for _, d := range prof.ExcludeDomains {
		if strings.EqualFold(strings.TrimSpace(d), host) {
			diag.InExclude = true
			break
		}
	}
	diag.InQUICDrop = isHostInDomainList(host, EffectiveQUICDropDomains(prof))

	if nrpt := detectNRPTConflictFn(host); nrpt != nil {
		diag.NRPTConflict = formatNRPTConflict(nrpt)
	}

	// Stage 1: DoH DNS Resolution (+ lightweight System DNS comparison for poisoning / NRPT detection)
	dnsRes, err := resolveSiteDiagFn(ctx, resolver, host, false)
	if err != nil || dnsRes == nil || len(dnsRes.IPs) == 0 {
		diag.Verdict = "DNS_FAIL"
		diag.Error = fmt.Sprintf("%v", err)
		diag.Summary = "Домен не удалось разрезолвить через DoH DNS"
		diag.Recommendation = "Проверьте правильность написания домена или доступность интернета."
		diag.SuggestedAct = "none"
		return diag
	}
	dohIP := dnsRes.IPs[0]
	ip := dohIP.String()
	diag.ResolvedIP = ip
	diag.DNSSource = dnsRes.Source
	if !isPublicSiteDiagIP(dohIP) {
		diag.Verdict = "DNS_FAIL"
		diag.Error = "blocked non-public destination IP"
		diag.Summary = fmt.Sprintf("Домен %s указывает на локальный или служебный IP (%s)", host, ip)
		diag.Recommendation = "Диагностика выполняется только для публичных сайтов."
		diag.SuggestedAct = "none"
		return diag
	}

	sysCtx, sysCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	sysRes, sysErr := resolveSiteDiagFn(sysCtx, resolver, host, true)
	sysCancel()
	if diag.NRPTConflict != "" && sysErr != nil {
		diag.Verdict = "DNS_NRPT_CONFLICT"
		diag.Error = sysErr.Error()
		diag.Summary = fmt.Sprintf("Стороннее правило Windows NRPT (%s) перехватывает %s мимо Kordon и не отвечает", diag.NRPTConflict, host)
		diag.Recommendation = "Отключите DNS-перехват в сторонней утилите (например, AI Unlocker / AG Unlocker) или удалите конфликтующее правило в Windows NRPT (Get-DnsClientNrptRule)."
		diag.SuggestedAct = "none"
		return diag
	}
	if sysErr == nil && sysRes != nil && len(sysRes.IPs) > 0 {
		sysIP := sysRes.IPs[0]
		diag.SystemIP = sysIP.String()
		if !dohIP.IsLoopback() && !dohIP.IsPrivate() && !dohIP.IsUnspecified() &&
			(sysIP.IsLoopback() || sysIP.IsPrivate() || sysIP.IsUnspecified()) {
			diag.DNSPoisoned = true
		}
	}

	totalStart := time.Now()

	// Stage 2: Raw TCP Connect with its own fresh timeout (distinguishes IP Blackhole from DPI/SNI block!)
	var boundIfIdx uint32
	if resolver != nil {
		boundIfIdx = resolver.BoundIfIndex()
	}
	tcpStart := time.Now()
	tcpCtx, tcpCancel := context.WithTimeout(ctx, 3*time.Second)
	rawConn, err := (&net.Dialer{Timeout: 3 * time.Second, Control: netif.ControlBindPublicDial(boundIfIdx)}).DialContext(tcpCtx, "tcp", net.JoinHostPort(ip, "443"))
	tcpCancel()
	if err != nil {
		diag.Verdict = "IP_BLACKHOLE"
		diag.Error = err.Error()
		diag.Summary = fmt.Sprintf("Жёсткая блокировка по IP (%s:443 не отвечает на TCP SYN)", ip)
		diag.Recommendation = "Провайдер/ТСПУ блокирует сам IP-адрес на входе (как у Telegram). Пакетный DPI-обход тут бессилен — нужен прокси или VPN."
		diag.SuggestedAct = "proxy_needed"
		return diag
	}
	defer rawConn.Close()
	diag.TCPMs = time.Since(tcpStart).Milliseconds()

	// Stage 3: TLS Handshake with its own fresh timeout (catches SNI/DPI drops or seqovl CDN rejections!)
	tlsStart := time.Now()
	tlsCtx, tlsCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	_ = rawConn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	err = tlsConn.HandshakeContext(tlsCtx)
	tlsCancel()
	if err != nil {
		diag.Verdict = "TLS_DPI_BLOCK"
		diag.Error = err.Error()
		diag.TLSMs = time.Since(tlsStart).Milliseconds()
		if diag.InExclude {
			diag.Summary = "TLS заблокирован, при этом домен находится в «Исключениях»"
			diag.Recommendation = "Уберите домен из исключений или добавьте в обход."
			diag.SuggestedAct = "add_custom"
		} else if prof.CoverageMode == "all_foreign" {
			diag.Summary = "TCP прошёл, но TLS-рукопожатие сброшено (конфликт CDN с seqovl или строгий ТСПУ)"
			diag.Recommendation = "Попробуйте сначала добавить домен в «Исключения» (если это незаблокированный CDN вроде Epic/Akamai), либо запустите «Авто-синтез» с новыми AutoTTL/FakedSplit стратегиями."
			diag.SuggestedAct = "add_exclude"
		} else {
			diag.Summary = "TCP прошёл, но TLS заблокирован DPI по SNI"
			diag.Recommendation = "Добавьте домен в список обхода — Kordon начнёт применять обход ТСПУ для этого сайта."
			diag.SuggestedAct = "add_custom"
		}
		return diag
	}
	diag.TLSMs = time.Since(tlsStart).Milliseconds()

	// Stage 4: HTTP GET + >36KB Payload Read (detects 16-20KB TSPU stall!)
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", host)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		diag.Verdict = "TLS_DPI_BLOCK"
		diag.Error = err.Error()
		diag.Summary = "Соединение разорвано при отправке HTTP-запроса"
		diag.Recommendation = "Попробуйте пересинтезировать стратегии или переключить режим охвата."
		diag.SuggestedAct = "resynthesize"
		return diag
	}

	_ = rawConn.SetDeadline(time.Now().Add(4500 * time.Millisecond))
	buf := make([]byte, 8192)
	totalRead := 0
	var firstLine string
	var hdrBuf strings.Builder
	for totalRead < 40*1024 {
		n, rerr := tlsConn.Read(buf)
		if n > 0 {
			if firstLine == "" {
				hdrBuf.Write(buf[:n])
				s := hdrBuf.String()
				if idx := strings.IndexAny(s, "\r\n"); idx > 0 {
					firstLine = strings.TrimSpace(s[:idx])
					hdrBuf.Reset()
				} else if hdrBuf.Len() > 1024 {
					firstLine = strings.TrimSpace(s[:1024])
					hdrBuf.Reset()
				}
			}
			totalRead += n
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			diag.BytesRead = totalRead
			diag.TotalMs = time.Since(totalStart).Milliseconds()
			diag.HTTPStatus = firstLine
			diag.Error = rerr.Error()
			if totalRead >= 12*1024 && totalRead <= 24*1024 {
				diag.Verdict = "STALL_16KB"
				diag.Summary = fmt.Sprintf("Обнаружен срез ТСПУ на %.1f КБ! Сайт начинает грузиться и зависает.", float64(totalRead)/1024.0)
				diag.Recommendation = "Запустите «Авто-синтез» (попробует AutoTTL и FakedSplit) или уберите сайт из исключений, если он там был."
				diag.SuggestedAct = "resynthesize"
				return diag
			}
			if totalRead > 0 {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() && firstLine != "" {
					// Partial response timed out waiting on keep-alive/close after valid HTTP headers.
					break
				}
				diag.Verdict = "TLS_DPI_BLOCK"
				diag.Summary = "Соединение сброшено при чтении ответа после TLS"
				diag.Recommendation = "Попробуйте запустить Авто-синтез или добавить сайт в исключения (если CDN не любит фейки)."
				diag.SuggestedAct = "resynthesize"
				return diag
			}
			diag.Verdict = "TLS_DPI_BLOCK"
			diag.Summary = "Таймаут чтения ответа после TLS"
			diag.Recommendation = "Попробуйте добавить сайт в исключения (если CDN не любит фейки) или запустить Авто-синтез."
			diag.SuggestedAct = "add_exclude"
			return diag
		}
	}

	diag.BytesRead = totalRead
	diag.TotalMs = time.Since(totalStart).Milliseconds()
	diag.HTTPStatus = firstLine
	if strings.Contains(firstLine, " 451 ") {
		diag.Verdict = "GEO_BLOCK"
		diag.Summary = fmt.Sprintf("Региональная блокировка на стороне самого сайта (%s)", firstLine)
		diag.Recommendation = "Сайт сам ограничивает доступ из РФ (HTTP 451). Пакетный обход ТСПУ не снимает геоблок — нужен SNI-прокси или VPN."
		diag.SuggestedAct = "proxy_needed"
		return diag
	}
	diag.Verdict = "OK"
	diag.Summary = fmt.Sprintf("Сайт доступен через Kordon (%s, скачано %.1f КБ за %d мс)", firstLine, float64(totalRead)/1024.0, diag.TotalMs)
	if !diag.InQUICDrop {
		diag.Recommendation = "Сетевых блокировок не обнаружено. Если сайт подвисает в браузере, попробуйте отключить QUIC (принудительный TCP)."
		diag.SuggestedAct = "add_quic_drop"
	} else {
		diag.Recommendation = "Сетевых блокировок не обнаружено (QUIC для домена уже переведён на TCP). Проверьте, не включён ли сторонний Secure DNS."
		diag.SuggestedAct = "none"
	}
	if diag.NRPTConflict != "" {
		diag.Recommendation += fmt.Sprintf(" Внимание: домен сейчас перенаправляется сторонним правилом Windows NRPT (%s) в обход DNS Kordon.", diag.NRPTConflict)
	}
	return diag
}

var resolveSiteDiagFn = func(ctx context.Context, resolver *dns.Resolver, host string, useSystemOnly bool) (*dns.ResolveResult, error) {
	if resolver == nil {
		return nil, fmt.Errorf("DNS resolver not configured")
	}
	return resolver.Resolve(ctx, host, useSystemOnly)
}
