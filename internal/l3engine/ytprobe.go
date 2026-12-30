package l3engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

// YouTubeNodeResult records the measured throughput of a single YouTube GGC cache node.
type YouTubeNodeResult struct {
	Host       string `json:"host"`
	Cluster    string `json:"cluster"`
	Status     string `json:"status"` // "fast", "slow", "throttled", "unreachable"
	SpeedKBps  int64  `json:"speed_kbps"`
	BytesRead  int64  `json:"bytes_read"`
	LatencyMs  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
}

// YouTubeClusterReport summarizes a live multi-node GGC speed probe.
type YouTubeClusterReport struct {
	StartedAt                time.Time           `json:"started_at"`
	DurationMs               int64               `json:"duration_ms"`
	Verdict                  string              `json:"verdict"` // "fast", "mixed", "all_slow", "unknown"
	Summary                  string              `json:"summary"`
	Recommendation           string              `json:"recommendation"`
	Nodes                    []YouTubeNodeResult `json:"nodes"`
	RecommendedBlockClusters []string            `json:"recommended_block_clusters,omitempty"`
	ActiveBlockedClusters    []string            `json:"active_blocked_clusters,omitempty"`
}

const (
	ytProbeRangeBytes   = 2 * 1024 * 1024 // ~2 MiB range download per unique node
	ytFastThresholdKBps = 350             // >= 350 KB/s smoothly buffers 1080p
	ytThrottledMaxKBps  = 150             // < 150 KB/s indicates ISP/TSPU GGC policing (often ~17-80 KB/s)
	ytProbeMaxNodes     = 6
	ytProbeNodeTimeout  = 10 * time.Second
)

var defaultYTProbeVideos = []string{
	"https://www.youtube.com/watch?v=aqz-KE-bpKQ", // Big Buck Bunny 60fps 4K
	"https://www.youtube.com/watch?v=jNQXAC9IVRw", // Me at the zoo
	"https://www.youtube.com/watch?v=dQw4w9WgXcQ", // High-traffic global CDN video
	"https://www.youtube.com/watch?v=LXb3EKWsInQ", // Costa Rica 4K 60fps
}

var ytPlaybackURLRe = regexp.MustCompile(`https://rr[0-9]+---sn-[a-z0-9-]+\.googlevideo\.com/videoplayback[^"'\\\s<>]+`)

// ExtractGoogleVideoURLs pulls unique, validated rrN---sn-<cluster>.googlevideo.com/videoplayback URLs
// from YouTube watch page HTML / ytInitialPlayerResponse JSON.
func ExtractGoogleVideoURLs(body string) []string {
	if body == "" {
		return nil
	}
	// Unescape common JSON sequences found inside ytInitialPlayerResponse scripts
	unescaped := strings.ReplaceAll(body, `\u0026`, "&")
	unescaped = strings.ReplaceAll(unescaped, `\/`, "/")

	matches := ytPlaybackURLRe.FindAllString(unescaped, -1)
	if len(matches) == 0 {
		return nil
	}

	// Skip SABR-only URLs (which require POST protobuf) when direct videoplayback URLs are available
	var nonSABR, sabr []string
	for _, raw := range matches {
		if strings.Contains(raw, "sabr=1") {
			sabr = append(sabr, raw)
		} else {
			nonSABR = append(nonSABR, raw)
		}
	}
	orderedMatches := append(nonSABR, sabr...)

	seenHost := make(map[string]bool, ytProbeMaxNodes)
	seenCluster := make(map[string]bool, ytProbeMaxNodes)
	primary := make([]string, 0, ytProbeMaxNodes)
	extra := make([]string, 0, ytProbeMaxNodes)

	for _, raw := range orderedMatches {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if !dns.IsGoogleVideoNodeHost(host) {
			continue
		}
		if seenHost[host] {
			continue
		}
		// Skip signature-only cipher entries that lack direct "sig=" or "n=" query args if empty
		if u.RawQuery == "" {
			continue
		}
		seenHost[host] = true
		cluster := dns.GoogleVideoClusterPrefix(host)
		if !seenCluster[cluster] {
			seenCluster[cluster] = true
			primary = append(primary, raw)
		} else {
			extra = append(extra, raw)
		}
	}

	out := append(primary, extra...)
	if len(out) > ytProbeMaxNodes {
		out = out[:ytProbeMaxNodes]
	}
	return out
}

func newYTProbeHTTPClient(resolver *dns.Resolver, timeout time.Duration) *http.Client {
	var boundIfIdx uint32
	if resolver != nil {
		boundIfIdx = resolver.BoundIfIndex()
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: netif.ControlBindPublicDial(boundIfIdx)}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many YouTube probe redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("blocked non-HTTPS redirect %q", req.URL.Scheme)
			}
			h := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
			if h == "youtube.com" || strings.HasSuffix(h, ".youtube.com") ||
				h == "youtu.be" || strings.HasSuffix(h, ".googlevideo.com") {
				return nil
			}
			return fmt.Errorf("blocked off-domain redirect host %q", h)
		},
		Transport: &http.Transport{
			DisableKeepAlives:   true,
			ForceAttemptHTTP2:   false, // HTTP/1.1 avoids slow H2 preamble under wssize:wsize=1
			TLSHandshakeTimeout: 7 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return dialer.DialContext(ctx, network, addr)
				}
				if resolver != nil && net.ParseIP(host) == nil {
					if res, rerr := resolver.Resolve(ctx, host, false); rerr == nil && len(res.IPs) > 0 {
						return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(res.IPs[0].String(), port))
					}
				}
				return dialer.DialContext(ctx, "tcp4", addr)
			},
		},
	}
}

func fetchYouTubePlaybackURLs(ctx context.Context, client *http.Client, videoURL string) []string {
	urls := defaultYTProbeVideos
	if custom := strings.TrimSpace(videoURL); custom != "" {
		if u, err := url.Parse(custom); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			h := strings.ToLower(u.Hostname())
			if h == "youtube.com" || strings.HasSuffix(h, ".youtube.com") || h == "youtu.be" {
				urls = append([]string{custom}, urls...)
			}
		}
	}

	collected := make([]string, 0, ytProbeMaxNodes)
	seenHost := make(map[string]bool, ytProbeMaxNodes)

	// 1. Query YouTube InnerTube IOS/ANDROID_VR in parallel across test videos (fast, direct GET-able URLs)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, vurl := range urls {
		vid := extractYouTubeVideoID(vurl)
		if vid == "" {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			found := fetchInnerTubePlaybackURLs(ctx, client, id)
			mu.Lock()
			defer mu.Unlock()
			for _, u := range found {
				if parsed, err := url.Parse(u); err == nil {
					h := strings.ToLower(parsed.Hostname())
					if !seenHost[h] && len(collected) < ytProbeMaxNodes {
						seenHost[h] = true
						collected = append(collected, u)
					}
				}
			}
		}(vid)
	}
	wg.Wait()

	// 2. Fallback to watch page HTML ONLY if InnerTube returned nothing (e.g. API change)
	if len(collected) == 0 {
		for _, vurl := range urls[:min(2, len(urls))] {
			if ctx.Err() != nil || len(collected) >= ytProbeMaxNodes {
				break
			}
			reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, vurl, nil)
			if err != nil {
				cancel()
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			req.Header.Set("Cookie", "CONSENT=YES+cb.20240101-01-p0.en+FX+999")
			resp, err := client.Do(req)
			if err != nil {
				cancel()
				continue
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1500*1024))
			resp.Body.Close()
			cancel()

			for _, u := range ExtractGoogleVideoURLs(string(raw)) {
				if parsed, err := url.Parse(u); err == nil {
					h := strings.ToLower(parsed.Hostname())
					if !seenHost[h] {
						seenHost[h] = true
						collected = append(collected, u)
					}
				}
			}
		}
	}

	if len(collected) > ytProbeMaxNodes {
		collected = collected[:ytProbeMaxNodes]
	}
	return collected
}

func extractYouTubeVideoID(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if h == "youtu.be" {
		return strings.Trim(u.Path, "/")
	}
	if v := u.Query().Get("v"); v != "" {
		return v
	}
	return ""
}

func fetchInnerTubePlaybackURLs(ctx context.Context, client *http.Client, videoID string) []string {
	clients := []struct {
		name      string
		version   string
		ua        string
		extraCtx  map[string]any
	}{
		{
			name:    "ANDROID_VR",
			version: "1.65.10",
			ua:      "com.google.android.apps.youtube.vr.oculus/1.65.10 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip",
		},
		{
			name:    "IOS",
			version: "20.10.4",
			ua:      "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)",
		},
	}

	var out []string
	seen := make(map[string]bool)
	for _, cl := range clients {
		payload := map[string]any{
			"videoId": videoID,
			"context": map[string]any{
				"client": map[string]any{
					"clientName":    cl.name,
					"clientVersion": cl.version,
					"hl":            "en",
					"gl":            "US",
				},
			},
		}
		bodyBytes, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", strings.NewReader(string(bodyBytes)))
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", cl.ua)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		cancel()

		for _, u := range ExtractGoogleVideoURLs(string(raw)) {
			if strings.Contains(u, "sabr=1") {
				continue
			}
			if parsed, perr := url.Parse(u); perr == nil {
				h := strings.ToLower(parsed.Hostname())
				if !seen[h] {
					seen[h] = true
					out = append(out, u)
				}
			}
		}
		if len(out) >= 2 {
			break
		}
	}
	return out
}

func measureGoogleVideoNode(ctx context.Context, client *http.Client, playbackURL string) YouTubeNodeResult {
	u, err := url.Parse(playbackURL)
	if err != nil {
		return YouTubeNodeResult{Status: "unreachable", Error: err.Error()}
	}
	host := strings.ToLower(u.Hostname())
	cluster := dns.GoogleVideoClusterPrefix(host)
	res := YouTubeNodeResult{Host: host, Cluster: cluster}

	// Send the EXACT untouched signed URL (mutating query params invalidates YouTube's signature -> HTTP 403!)
	// and cap the sample to ~2 MiB via the standard HTTP Range header.
	// Retry once on early reset/timeout so zapret2's cold-start wssize_first_retry is handled identically to Chrome!
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	if strings.Contains(playbackURL, "c=IOS") {
		ua = "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)"
	} else if strings.Contains(playbackURL, "c=ANDROID_VR") {
		ua = "com.google.android.apps.youtube.vr.oculus/1.65.10 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip"
	}

	var resp *http.Response
	var start time.Time
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(150 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				res.Status = "unreachable"
				res.Error = ctx.Err().Error()
				return res
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, ytProbeNodeTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, playbackURL, nil)
		if err != nil {
			cancel()
			res.Status = "unreachable"
			res.Error = err.Error()
			return res
		}
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", ytProbeRangeBytes-1))
		req.Header.Set("User-Agent", ua)

		start = time.Now()
		resp, err = client.Do(req)
		if err != nil {
			cancel()
			res.LatencyMs = time.Since(start).Milliseconds()
			// If a 302 redirect moved us to another GGC node that failed, attribute to the actual failing node!
			if ue, ok := err.(*url.Error); ok {
				if ru, perr := url.Parse(ue.URL); perr == nil {
					if rh := strings.ToLower(ru.Hostname()); dns.IsGoogleVideoNodeHost(rh) {
						res.Host = rh
						res.Cluster = dns.GoogleVideoClusterPrefix(rh)
					}
				}
			}
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			res.Status = "unreachable"
			res.Error = err.Error()
			return res
		}
		defer cancel()
		break
	}
	defer resp.Body.Close()
	res.LatencyMs = time.Since(start).Milliseconds()

	// Attribute the verdict to the actual node that served the stream after any redirect
	if resp.Request != nil && resp.Request.URL != nil {
		if finalHost := strings.ToLower(resp.Request.URL.Hostname()); dns.IsGoogleVideoNodeHost(finalHost) {
			res.Host = finalHost
			res.Cluster = dns.GoogleVideoClusterPrefix(finalHost)
		}
	}

	if resp.StatusCode >= 400 {
		res.Status = "unreachable"
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}

	dlStart := time.Now()
	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, ytProbeRangeBytes))
	elapsed := time.Since(dlStart)
	if elapsed < 25*time.Millisecond {
		elapsed = 25 * time.Millisecond
	}
	res.BytesRead = n

	if n == 0 {
		res.Status = "unreachable"
		if readErr != nil {
			res.Error = readErr.Error()
		} else {
			res.Error = "пустой ответ видеопотока"
		}
		return res
	}

	// Calculate sustained throughput in KB/s (1024 bytes/sec)
	kbps := int64(float64(n) / 1024.0 / elapsed.Seconds())
	res.SpeedKBps = kbps

	switch {
	case readErr != nil && n < ytProbeRangeBytes:
		res.Error = fmt.Sprintf("обрыв/ошибка на %d КБ: %v", n/1024, readErr)
		if kbps < ytThrottledMaxKBps {
			res.Status = "throttled"
		} else {
			res.Status = "slow"
		}
	case kbps >= ytFastThresholdKBps:
		res.Status = "fast"
	case kbps < ytThrottledMaxKBps:
		res.Status = "throttled"
	default:
		res.Status = "slow"
	}
	return res
}

// ClassifyYouTubeClusterResults computes the honest overall verdict and safe cluster block list.
// Safety rule: clusters are ONLY recommended for blocking when verdict == "mixed" (at least one fast
// cluster exists alongside throttled/unreachable clusters), so YouTube can NEVER be broken!
func ClassifyYouTubeClusterResults(nodes []YouTubeNodeResult, activeBlocked []string) YouTubeClusterReport {
	rep := YouTubeClusterReport{
		Nodes:                 nodes,
		ActiveBlockedClusters: activeBlocked,
	}
	if len(nodes) == 0 {
		rep.Verdict = "unknown"
		rep.Summary = "Не удалось получить ссылки на видеопоток YouTube (ограничение выдачи или нет сети)"
		rep.Recommendation = "Повторите проверку или вставьте ссылку на любое открытое видео YouTube."
		return rep
	}

	fastClusters := make(map[string]bool)
	badClusters := make(map[string]bool)
	fastCount := 0
	badCount := 0

	for _, n := range nodes {
		switch n.Status {
		case "fast":
			fastCount++
			if n.Cluster != "" {
				fastClusters[n.Cluster] = true
			}
		case "throttled", "unreachable":
			badCount++
			if n.Cluster != "" {
				badClusters[n.Cluster] = true
			}
		}
	}

	switch {
	case fastCount > 0 && badCount == 0:
		rep.Verdict = "fast"
		if fastCount == len(nodes) {
			rep.Summary = fmt.Sprintf("Все проверенные видео-серверы YouTube работают быстро (%d/%d)", fastCount, len(nodes))
		} else {
			rep.Summary = fmt.Sprintf("%d из %d серверов YouTube работают быстро, остальные — со средней скоростью", fastCount, len(nodes))
		}
		rep.Recommendation = "Принудительная блокировка GGC-кластеров не требуется."
	case fastCount > 0 && badCount > 0:
		rep.Verdict = "mixed"
		rec := make([]string, 0, len(badClusters))
		for c := range badClusters {
			if !fastClusters[c] {
				rec = append(rec, c)
			}
		}
		sort.Strings(rec)
		rep.RecommendedBlockClusters = rec
		rep.Summary = fmt.Sprintf("Найдены «придушенные» кластеры YouTube (%d быстрых, %d медленных/недоступных)", fastCount, badCount)
		if len(rec) > 0 {
			rep.Recommendation = "Нажмите «Исключить медленные кластеры в DNS» — Kordon отдаст NXDOMAIN только для них (без правки hosts), и плеер сразу перейдёт на быстрые серверы."
		} else {
			rep.Recommendation = "В одном кластере есть и быстрые, и медленные узлы — блокировка всего кластера не рекомендуется."
		}
	default:
		rep.Verdict = "all_slow"
		rep.Summary = fmt.Sprintf("Все проверенные видео-серверы YouTube медленные или недоступны (0/%d быстрых)", len(nodes))
		rep.Recommendation = "Не блокируйте GGC-кластеры (иначе видео перестанут открываться). Вместо этого нажмите «Подобрать заново» или включите «Принудительный TCP для YouTube»."
	}
	return rep
}

// ProbeYouTubeClusters runs an on-demand live throughput check against real YouTube googlevideo nodes.
func ProbeYouTubeClusters(ctx context.Context, resolver *dns.Resolver, videoURL string, activeBlocked []string) YouTubeClusterReport {
	started := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	client := newYTProbeHTTPClient(resolver, ytProbeNodeTimeout+2*time.Second)

	urls := fetchYouTubePlaybackURLs(pCtx, client, videoURL)
	if len(urls) == 0 {
		rep := ClassifyYouTubeClusterResults(nil, activeBlocked)
		rep.StartedAt = started
		rep.DurationMs = time.Since(started).Milliseconds()
		return rep
	}

	nodes := make([]YouTubeNodeResult, len(urls))
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func(idx int, rawURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			nodes[idx] = measureGoogleVideoNode(pCtx, client, rawURL)
		}(i, u)
	}
	wg.Wait()

	// Sort fastest first for clean display
	sort.SliceStable(nodes, func(i, j int) bool {
		return nodes[i].SpeedKBps > nodes[j].SpeedKBps
	})

	rep := ClassifyYouTubeClusterResults(nodes, activeBlocked)
	rep.StartedAt = started
	rep.DurationMs = time.Since(started).Milliseconds()
	return rep
}
