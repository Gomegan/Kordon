package l3engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"kordon/internal/dns"
)

func TestBlock2SyndataTCPSegAndPinnedStrategies(t *testing.T) {
	// Verify new 2026 strategy families exist and fit cleanly inside ProbePortBase..ProbePortMax
	synSpec := FindStrategy("fake_syndata_disorder")
	if synSpec.ID != "fake_syndata_disorder" || len(synSpec.PreArgs) == 0 {
		t.Fatalf("expected fake_syndata_disorder with PreArgs in Catalog")
	}
	segSpec := FindStrategy("fake_tcpseg_md5")
	if segSpec.ID != "fake_tcpseg_md5" || len(segSpec.TLSArgs) == 0 {
		t.Fatalf("expected fake_tcpseg_md5 in Catalog")
	}

	dir := t.TempDir()
	probeArgs, slotMap := BuildProbeWinwsArgs(dir, Catalog)
	if slotMap["fake_syndata_disorder"] == 0 || slotMap["fake_tcpseg_md5"] == 0 {
		t.Fatalf("new strategies missing from probe slotMap: %v", slotMap)
	}
	probeJoined := strings.Join(probeArgs, " ")
	if !strings.Contains(probeJoined, "--payload=empty") || !strings.Contains(probeJoined, "syndata:blob=tls_sferum") || !strings.Contains(probeJoined, ":kpre=1") {
		t.Errorf("probe args missing phase-0 syndata dispatch: %s", probeJoined)
	}
	if !strings.Contains(probeJoined, "tcpseg:pos=0,midsld:seqovl=568") {
		t.Errorf("probe args missing tcpseg strategy: %s", probeJoined)
	}

	// Verify syndata enables :haspre=1 and --ipcache-hostname=1 even when YouTubeWSMode=="disabled"
	p := DefaultProfile()
	p.YouTubeWSMode = "disabled"
	p.GeneralStrategy = "fake_syndata_disorder"
	p.PinnedStrategies = map[string]string{
		"stubborn.example.org": "fake_tcpseg_md5",
		"fast.example.org":     "direct_none",
	}
	if err := EnsureUserLists(dir, p); err != nil {
		t.Fatalf("EnsureUserLists: %v", err)
	}
	args := BuildWinwsArgs(dir, p)
	joined := strings.Join(args, " ")

	if !strings.Contains(joined, "--ipcache-hostname=1") {
		t.Errorf("expected --ipcache-hostname=1 when syndata PreArgs are active")
	}
	if !strings.Contains(joined, ":haspre=1") || !strings.Contains(joined, ":kpre=1") {
		t.Errorf("expected kordon_circular :haspre=1 and :kpre=1 tags when syndata is in class chain")
	}

	idxPin := strings.Index(joined, "--name=Pinned_fake_tcpseg_md5")
	idxDirectPin := strings.Index(joined, "--name=Pinned_direct_none")
	idxDC := strings.Index(joined, "--name=DiscordTCPAndPhotos")
	idxGen := strings.Index(joined, "--name=GeneralDomainTLS")
	if idxPin < 0 || idxDirectPin < 0 || idxDC < 0 || idxGen < 0 {
		t.Fatalf("missing expected pinned/class profiles (pin=%d direct=%d dc=%d gen=%d)", idxPin, idxDirectPin, idxDC, idxGen)
	}
	if idxPin >= idxDC || idxDirectPin >= idxDC || idxPin >= idxGen {
		t.Errorf("pinned profiles must precede Discord/General profiles")
	}

	// Changing PinnedStrategies restarts winws2 ONLY (never GameFilter/ECMP)
	base := DefaultProfile()
	if !winwsProfileChanged(base, p) {
		t.Errorf("expected winwsProfileChanged=true when PinnedStrategies changes")
	}
	if gameFilterSyncNeeded(gameFilterOptionsForProfile(base), true, p) {
		t.Errorf("expected gameFilterSyncNeeded=false when only PinnedStrategies changes")
	}

	// Changing BlockedYTClusters requires ZERO winws2 or GameFilter restarts (pure local DNS RAM update!)
	pYT := base
	pYT.BlockedYTClusters = []string{"sn-slow123"}
	if winwsProfileChanged(base, pYT) {
		t.Errorf("BlockedYTClusters must not restart winws2")
	}
	if gameFilterSyncNeeded(gameFilterOptionsForProfile(base), true, pYT) {
		t.Errorf("BlockedYTClusters must not restart GameFilter")
	}
}

func TestExtractGoogleVideoURLsAndClusterVerdicts(t *testing.T) {
	sample := `"url":"https:\/\/rr3---sn-gvnuxaxjvh-c35e.googlevideo.com\/videoplayback?expire=1\u0026itag=140","url":"https://rr1---sn-4g5e6n7s.googlevideo.com/videoplayback?expire=2&itag=137","url":"https://redirector.googlevideo.com/videoplayback?x=1"`
	urls := ExtractGoogleVideoURLs(sample)
	if len(urls) != 2 {
		t.Fatalf("expected 2 valid unique GGC URLs, got %d: %v", len(urls), urls)
	}

	// Mixed verdict (1 fast + 1 throttled + 1 unreachable) -> recommends ONLY slow/dead clusters
	mixed := ClassifyYouTubeClusterResults([]YouTubeNodeResult{
		{Host: "rr1---sn-good1.googlevideo.com", Cluster: "sn-good1", Status: "fast", SpeedKBps: 2400},
		{Host: "rr2---sn-bad17k.googlevideo.com", Cluster: "sn-bad17k", Status: "throttled", SpeedKBps: 17},
		{Host: "rr3---sn-dead9.googlevideo.com", Cluster: "sn-dead9", Status: "unreachable"},
	}, nil)
	if mixed.Verdict != "mixed" {
		t.Fatalf("expected verdict=mixed, got %q", mixed.Verdict)
	}
	if strings.Join(mixed.RecommendedBlockClusters, ",") != "sn-bad17k,sn-dead9" {
		t.Fatalf("unexpected RecommendedBlockClusters: %v", mixed.RecommendedBlockClusters)
	}

	// Safety guard: all_slow MUST NEVER recommend blocking any clusters!
	allSlow := ClassifyYouTubeClusterResults([]YouTubeNodeResult{
		{Host: "rr1---sn-bad1.googlevideo.com", Cluster: "sn-bad1", Status: "throttled", SpeedKBps: 18},
		{Host: "rr2---sn-bad2.googlevideo.com", Cluster: "sn-bad2", Status: "unreachable"},
	}, nil)
	if allSlow.Verdict != "all_slow" || len(allSlow.RecommendedBlockClusters) != 0 {
		t.Fatalf("all_slow must never recommend blocking clusters: verdict=%q rec=%v", allSlow.Verdict, allSlow.RecommendedBlockClusters)
	}
}

func TestLiveYouTubeClusterProbeOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_YT_PROBE") != "1" {
		t.Skip("set KORDON_LIVE_YT_PROBE=1 to run live YouTube GGC cluster speed test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	rep := ProbeYouTubeClusters(ctx, dns.NewResolver(), "", nil)
	t.Logf("LIVE YT PROBE: verdict=%s nodes=%d duration=%dms summary=%s", rep.Verdict, len(rep.Nodes), rep.DurationMs, rep.Summary)
	for _, n := range rep.Nodes {
		t.Logf("  node=%s cluster=%s status=%s speed=%dKB/s bytes=%d lat=%dms err=%s", n.Host, n.Cluster, n.Status, n.SpeedKBps, n.BytesRead, n.LatencyMs, n.Error)
	}
	if len(rep.Nodes) == 0 {
		t.Fatalf("expected at least 1 real googlevideo node from YouTube")
	}
}

func TestYTProbeMidStreamAbortNotMarkedFast(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2097152")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 128*1024))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
	}))
	defer srv.Close()

	res := measureGoogleVideoNode(context.Background(), srv.Client(), srv.URL+"/videoplayback")
	if res.Status == "fast" {
		t.Fatalf("mid-stream aborted response must NOT be classified as fast: %+v", res)
	}
	if res.Error == "" {
		t.Fatalf("expected res.Error to describe mid-stream abort, got %+v", res)
	}

	// Verify ClassifyYouTubeClusterResults does not claim "Все проверенные..." when slow nodes exist
	mixedSpeed := ClassifyYouTubeClusterResults([]YouTubeNodeResult{
		{Host: "rr1---sn-a.googlevideo.com", Cluster: "sn-a", Status: "fast", SpeedKBps: 2500},
		{Host: "rr2---sn-b.googlevideo.com", Cluster: "sn-b", Status: "slow", SpeedKBps: 900},
	}, nil)
	if strings.Contains(mixedSpeed.Summary, "Все проверенные") {
		t.Fatalf("expected accurate summary when slow node exists alongside fast node, got %q", mixedSpeed.Summary)
	}
}
