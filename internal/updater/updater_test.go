package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsNewerVersionAndUnconfigured(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"2.1.0", "2.1.1", true},
		{"2.1.0", "v2.2.0", true},
		{"2.1.0", "3.0.0", true},
		{"2.1.0", "2.1.0", false},
		{"2.1.0", "v2.0.9", false},
		{"2.1.0", "2.1.0-beta.1", false},
	}
	for _, tc := range cases {
		if got := isNewerVersion(tc.cur, tc.latest); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.cur, tc.latest, got, tc.want)
		}
	}

	origRepo := ReleaseRepo
	ReleaseRepo = ""
	defer func() { ReleaseRepo = origRepo }()

	info, err := CheckLatest(context.Background())
	if err != nil {
		t.Fatalf("unconfigured CheckLatest returned error: %v", err)
	}
	if info.Configured || info.UpdateAvailable {
		t.Fatalf("expected unconfigured non-available result, got %+v", info)
	}
}

func allowTestHTTPURLs(t *testing.T) {
	t.Helper()
	orig := validateUpdateURLFn
	validateUpdateURLFn = func(string) error { return nil }
	t.Cleanup(func() { validateUpdateURLFn = orig })
}

func TestCheckLatestAndDownloadVerifySHA256(t *testing.T) {
	allowTestHTTPURLs(t)
	payload := []byte("mock-kordon-exe-binary")
	sumBytes := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sumBytes[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v9.9.9",
				HTMLURL: srv.URL + "/release",
				Body:    "Release notes",
				Assets: []githubAsset{
					{Name: "Kordon.exe", BrowserDownloadURL: srv.URL + "/Kordon.exe"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/SHA256SUMS.txt"},
				},
			})
		case "/SHA256SUMS.txt":
			_, _ = w.Write([]byte(wantHash + "  Kordon.exe\n"))
		case "/Kordon.exe":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	info, err := checkLatestFromURL(context.Background(), srv.URL+"/latest")
	if err != nil {
		t.Fatalf("checkLatestFromURL: %v", err)
	}
	if !info.UpdateAvailable || info.LatestVersion != "9.9.9" || info.SHA256 != wantHash {
		t.Fatalf("unexpected UpdateInfo: %+v", info)
	}

	dir := t.TempDir()
	dest := filepath.Join(dir, "new.exe")
	if err := DownloadAndVerify(context.Background(), info, dest); err != nil {
		t.Fatalf("DownloadAndVerify valid hash failed: %v", err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != string(payload) {
		t.Fatalf("downloaded payload mismatch")
	}

	// Tampered SHA-256 must fail and leave no destination file
	badInfo := *info
	badInfo.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	badDest := filepath.Join(dir, "bad.exe")
	if err := DownloadAndVerify(context.Background(), &badInfo, badDest); err == nil {
		t.Fatalf("expected SHA-256 mismatch error")
	}
	if _, err := os.Stat(badDest); err == nil {
		t.Fatalf("bad binary should not exist after failed verification")
	}
}

func TestMonitorAutoCheckWithTransientRetry(t *testing.T) {
	origRepo := ReleaseRepo
	ReleaseRepo = "Gomegan/Kordon"
	defer func() { ReleaseRepo = origRepo }()

	calls := 0
	m := NewMonitor()
	m.checkFn = func(ctx context.Context) (*UpdateInfo, error) {
		calls++
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		return &UpdateInfo{
			CurrentVersion:  "1.0.0",
			LatestVersion:   "1.1.0",
			DownloadURL:     "https://example.test/Kordon.exe",
			ReleaseURL:      "https://example.test/releases/v1.1.0",
			Notes:           "## Fixes\n- Auto update on startup",
			SHA256:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			UpdateAvailable: true,
			Configured:      true,
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.RunAutoCheck(ctx, 1, 1, 0, nil)

	snap := m.Status()
	if calls != 2 {
		t.Fatalf("expected 1 initial attempt + 1 retry (2 calls), got %d", calls)
	}
	if !snap.Checked || snap.Checking || snap.LastError != "" {
		t.Fatalf("unexpected monitor check flags: %+v", snap)
	}
	if !snap.UpdateAvailable || snap.LatestVersion != "1.1.0" || snap.DownloadURL == "" {
		t.Fatalf("expected cached update snapshot, got %+v", snap)
	}
}

func TestParallelRangeDownloadWithECMPRetryAndSHA256(t *testing.T) {
	allowTestHTTPURLs(t)
	// Tune chunking constants for fast deterministic unit testing
	origChunk, origMin, origWorkers := parallelChunkSize, parallelMinFileSize, parallelWorkers
	origFastAbort, origStall, origThresh := parallelFastAbortAfter, parallelStallTimeout, parallelFastThreshold
	parallelChunkSize = 64 * 1024
	parallelMinFileSize = 128 * 1024
	parallelWorkers = 4
	parallelFastAbortAfter = 180 * time.Millisecond
	parallelStallTimeout = 250 * time.Millisecond
	parallelFastThreshold = 10 * 1024
	defer func() {
		parallelChunkSize, parallelMinFileSize, parallelWorkers = origChunk, origMin, origWorkers
		parallelFastAbortAfter, parallelStallTimeout, parallelFastThreshold = origFastAbort, origStall, origThresh
	}()

	// Build a 300 KiB deterministic payload (5 chunks: 4x64KiB + 44KiB)
	payload := make([]byte, 300*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xff)
	}
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	var rangeCalls atomic.Int32
	var slowChunk2Triggered atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/download" {
			// Simulate GitHub 302 redirect to release-assets CDN
			http.Redirect(w, r, "/cdn/asset.exe", http.StatusFound)
			return
		}
		if r.URL.Path != "/cdn/asset.exe" {
			http.NotFound(w, r)
			return
		}
		rng := r.Header.Get("Range")
		if !strings.HasPrefix(rng, "bytes=") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(payload) {
			end = len(payload) - 1
		}
		rangeCalls.Add(1)

		// Simulate a bad ECMP branch on the FIRST attempt of chunk #2 (starts at 128KiB):
		// trickle slowly so the adaptive ECMP watchdog cancels it and retries on a fresh socket!
		if start == 128*1024 && end > start && slowChunk2Triggered.CompareAndSwap(false, true) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[start : start+1024])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(3 * time.Second):
				return
			}
		}

		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload[start : end+1])
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "Kordon-new.exe")
	info := &UpdateInfo{
		DownloadURL: srv.URL + "/download",
		SHA256:      wantHash,
	}

	started := time.Now()
	if err := DownloadAndVerify(context.Background(), info, dest); err != nil {
		t.Fatalf("parallel DownloadAndVerify failed: %v", err)
	}
	if time.Since(started) > 2*time.Second {
		t.Fatalf("expected slow ECMP chunk to abort and retry rapidly, took %v", time.Since(started))
	}
	if !slowChunk2Triggered.Load() {
		t.Fatalf("expected slow ECMP branch simulation on chunk #2 to trigger")
	}
	// 1 probe + 5 chunks + 1 retry of chunk #2 = at least 7 Range requests
	if got := rangeCalls.Load(); got < 7 {
		t.Fatalf("expected >= 7 HTTP Range requests (probe + 5 chunks + retry), got %d", got)
	}

	gotBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if len(gotBytes) != len(payload) || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("parallel downloaded payload does not match source (%d vs %d bytes)", len(gotBytes), len(payload))
	}

	// Verify fast-fail on bad SHA-256 in parallel mode
	badDest := filepath.Join(t.TempDir(), "Kordon-bad.exe")
	badInfo := &UpdateInfo{
		DownloadURL: srv.URL + "/download",
		SHA256:      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	if err := DownloadAndVerify(context.Background(), badInfo, badDest); err == nil {
		t.Fatalf("expected SHA-256 mismatch error in parallel mode")
	}
	if _, err := os.Stat(badDest); err == nil {
		t.Fatalf("tampered parallel file must not exist on disk")
	}
}

func TestParallelRangeDownloadCancelNeverRenamesTruncatedFile(t *testing.T) {
	allowTestHTTPURLs(t)
	origChunk, origMin, origWorkers := parallelChunkSize, parallelMinFileSize, parallelWorkers
	parallelChunkSize = 64 * 1024
	parallelMinFileSize = 128 * 1024
	parallelWorkers = 2
	defer func() {
		parallelChunkSize, parallelMinFileSize, parallelWorkers = origChunk, origMin, origWorkers
	}()

	payload := bytes.Repeat([]byte{0x42}, 256*1024)
	pSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(pSum[:])
	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(payload) {
			end = len(payload) - 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		if start == 0 && end == 0 {
			_, _ = w.Write(payload[:1])
			return
		}
		// Send half the first chunk then cancel the context mid-download.
		_, _ = w.Write(payload[start : start+1024])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "Kordon-cancel.exe")
	err := DownloadAndVerify(ctx, &UpdateInfo{DownloadURL: srv.URL + "/asset.exe", SHA256: payloadHash}, dest)
	if err == nil {
		t.Fatalf("expected error on canceled parallel download")
	}
	if _, serr := os.Stat(dest); serr == nil {
		t.Fatalf("canceled parallel download must never leave destination file %s", dest)
	}
	if _, serr := os.Stat(dest + ".part"); serr == nil {
		t.Fatalf("canceled parallel download must clean up .part file")
	}
}

func TestUpdaterFailClosedWithoutValidSHA256(t *testing.T) {
	allowTestHTTPURLs(t)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v9.9.9",
				HTMLURL: srv.URL + "/release",
				Assets: []githubAsset{
					{Name: "Kordon.exe", BrowserDownloadURL: srv.URL + "/Kordon.exe"},
					{Name: "SHA256SUMS.txt", BrowserDownloadURL: srv.URL + "/SHA256SUMS.txt"},
				},
			})
		case "/SHA256SUMS.txt":
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
		case "/Kordon.exe":
			_, _ = w.Write([]byte("mock-binary"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Failed SHA256SUMS.txt fetch must fail closed instead of returning empty SHA-256.
	if info, err := checkLatestFromURL(context.Background(), srv.URL+"/latest"); err == nil {
		t.Fatalf("expected error when SHA256SUMS.txt returns 503, got info=%+v", info)
	}

	// 2. DownloadAndVerify must refuse empty or malformed SHA-256 without creating dest.
	dir := t.TempDir()
	for _, badSHA := range []string{"", "not-a-hash", "1234"} {
		dest := filepath.Join(dir, "refused.exe")
		err := DownloadAndVerify(context.Background(), &UpdateInfo{
			DownloadURL: srv.URL + "/Kordon.exe",
			SHA256:      badSHA,
		}, dest)
		if !errors.Is(err, errSHA256Missing) {
			t.Fatalf("SHA256=%q expected errSHA256Missing, got %v", badSHA, err)
		}
		if _, serr := os.Stat(dest); serr == nil {
			t.Fatalf("destination file must not exist when SHA-256 is invalid (%q)", badSHA)
		}
	}
}

func TestDownloadLiveBenchmarkOptional(t *testing.T) {
	if os.Getenv("KORDON_LIVE_DL_BENCH") != "1" {
		t.Skip("set KORDON_LIVE_DL_BENCH=1 to benchmark live GitHub parallel download")
	}
	info, err := CheckLatest(context.Background())
	if err != nil {
		t.Fatalf("CheckLatest: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "Kordon-live.exe")
	started := time.Now()
	if err := DownloadAndVerify(context.Background(), info, dest); err != nil {
		t.Fatalf("live DownloadAndVerify: %v", err)
	}
	st, err := os.Stat(dest)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	sec := time.Since(started).Seconds()
	t.Logf("LIVE PARALLEL v%s: %.2f MB in %.2fs = %.2f MB/s (SHA-256 verified=%v)",
		info.LatestVersion, float64(st.Size())/(1<<20), sec, (float64(st.Size())/(1<<20))/sec, info.SHA256 != "")
}

func TestUpdaterSecurityControlsAndPE64AndEd25519(t *testing.T) {
	// 1. Strict HTTPS + GitHub host pinning (rejects HTTP, foreign hosts, userinfo)
	for _, okURL := range []string{
		"https://api.github.com/repos/Gomegan/Kordon/releases/latest",
		"https://github.com/Gomegan/Kordon/releases/download/v1.5.3/Kordon.exe",
		"https://objects.githubusercontent.com/github-production-release-asset/123",
	} {
		if err := validateUpdateURL(okURL); err != nil {
			t.Errorf("validateUpdateURL(%q) unexpected err: %v", okURL, err)
		}
	}
	for _, badURL := range []string{
		"http://github.com/Gomegan/Kordon/releases/download/v1.5.3/Kordon.exe",
		"https://evil.example.com/Kordon.exe",
		"https://user:pass@github.com/Kordon.exe",
		"file:///C:/Kordon.exe",
	} {
		if err := validateUpdateURL(badURL); err == nil {
			t.Errorf("validateUpdateURL(%q) expected rejection", badURL)
		}
	}

	// 2. Redirect to non-GitHub host rejected by checkUpdateRedirect
	evilReq, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/payload.exe", nil)
	if err := checkUpdateRedirect(evilReq, []*http.Request{evilReq}); err == nil {
		t.Fatalf("expected redirect to foreign host rejected")
	}

	// 3. Conflicting duplicate checksums rejected
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("b", 64)
	if _, err := parseSHA256Sums(h1+"  Kordon.exe\n"+h2+"  Kordon.exe\n", "Kordon.exe"); err == nil {
		t.Fatalf("expected conflicting duplicate checksums rejected")
	}
	if got, err := parseSHA256Sums(h1+"  Kordon.exe\n"+h1+"  *Kordon.exe\n", "Kordon.exe"); err != nil || got != h1 {
		t.Fatalf("expected identical duplicate checksum accepted, got %q err=%v", got, err)
	}

	// 4. Oversized payload returns explicit error
	origMax := maxUpdateBytes
	maxUpdateBytes = 512
	defer func() { maxUpdateBytes = origMax }()
	tmpPath := filepath.Join(t.TempDir(), "over.part")
	over := bytes.NewReader(bytes.Repeat([]byte("X"), 1024))
	if err := streamResponseToVerifiedFile(over, h1, tmpPath, tmpPath+".out", time.Now()); err == nil || !strings.Contains(err.Error(), "превышает максимальный размер") {
		t.Fatalf("expected oversized error, got %v", err)
	}
	maxUpdateBytes = origMax

	// 5. Draft / prerelease skipped and exact Kordon.exe selected
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/draft":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v9.9.9", Draft: true})
		case "/pre":
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v9.9.9", Prerelease: true})
		case "/assets":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v9.9.9",
				Assets: []githubAsset{
					{Name: "other-tool.exe", BrowserDownloadURL: srv.URL + "/other.exe"},
					{Name: "Kordon.exe", BrowserDownloadURL: srv.URL + "/Kordon.exe"},
				},
			})
		}
	}))
	defer srv.Close()

	origValidate := validateUpdateURLFn
	validateUpdateURLFn = func(string) error { return nil }
	defer func() { validateUpdateURLFn = origValidate }()

	for _, ep := range []string{"/draft", "/pre"} {
		info, err := checkLatestFromURL(context.Background(), srv.URL+ep)
		if err != nil || info.UpdateAvailable {
			t.Fatalf("%s should skip draft/prerelease, got info=%+v err=%v", ep, info, err)
		}
	}
	info, err := checkLatestFromURL(context.Background(), srv.URL+"/assets")
	if err != nil || !strings.HasSuffix(info.DownloadURL, "/Kordon.exe") {
		t.Fatalf("expected exact Kordon.exe asset selected, got %+v err=%v", info, err)
	}

	// 5b. DownloadAndVerify cleanly overwrites an already-existing empty os.CreateTemp destination file.
	existingTmp, err := os.CreateTemp(t.TempDir(), "Kordon-update-*.exe")
	if err != nil {
		t.Fatal(err)
	}
	existingPath := existingTmp.Name()
	_ = existingTmp.Close()
	dlPayload := []byte("fresh-release-bytes")
	dlSum := sha256.Sum256(dlPayload)
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(dlPayload)
	}))
	defer dlSrv.Close()
	if err := DownloadAndVerify(context.Background(), &UpdateInfo{
		DownloadURL: dlSrv.URL + "/Kordon.exe",
		SHA256:      hex.EncodeToString(dlSum[:]),
	}, existingPath); err != nil {
		t.Fatalf("DownloadAndVerify into pre-existing empty temp file failed: %v", err)
	}
	gotDL, err := os.ReadFile(existingPath)
	if err != nil || !bytes.Equal(gotDL, dlPayload) {
		t.Fatalf("unexpected overwritten payload: %q err=%v", gotDL, err)
	}

	// 6. Ed25519 detached signature verification
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sums := []byte(h1 + "  Kordon.exe\n")
	sig := ed25519.Sign(priv, sums)
	pubHex := hex.EncodeToString(pub)
	if err := VerifySHA256SumsSignature(sums, sig, pubHex); err != nil {
		t.Fatalf("valid raw Ed25519 sig failed: %v", err)
	}
	if err := VerifySHA256SumsSignature(sums, []byte(hex.EncodeToString(sig)), pubHex); err != nil {
		t.Fatalf("valid hex Ed25519 sig failed: %v", err)
	}
	if err := VerifySHA256SumsSignature(append(sums, '!'), sig, pubHex); err == nil {
		t.Fatalf("tampered SHA256SUMS.txt must fail Ed25519 verification")
	}

	// 7. PE64 validation
	dir := t.TempDir()
	peBuf := make([]byte, 512)
	peBuf[0], peBuf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(peBuf[0x3C:0x40], 0x80)
	copy(peBuf[0x80:0x84], []byte("PE\x00\x00"))
	binary.LittleEndian.PutUint16(peBuf[0x84:0x86], 0x8664)
	binary.LittleEndian.PutUint16(peBuf[0x98:0x9A], 0x020B)
	peFile := filepath.Join(dir, "valid.exe")
	if err := os.WriteFile(peFile, peBuf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWindowsPE64(peFile); err != nil {
		t.Fatalf("expected valid PE64 accepted, got %v", err)
	}
	badFile := filepath.Join(dir, "bad.exe")
	if err := os.WriteFile(badFile, []byte("not-a-pe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWindowsPE64(badFile); err == nil {
		t.Fatalf("expected invalid PE64 rejected")
	}

	// 8. RollbackExeSwap restores .old
	curExe := filepath.Join(dir, "Kordon.exe")
	newExe := filepath.Join(dir, "Kordon-new.exe")
	if err := os.WriteFile(curExe, []byte("old-bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newExe, []byte("new-bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyExeSwap(curExe, newExe); err != nil {
		t.Fatalf("ApplyExeSwap: %v", err)
	}
	if err := RollbackExeSwap(curExe); err != nil {
		t.Fatalf("RollbackExeSwap: %v", err)
	}
	got, _ := os.ReadFile(curExe)
	if string(got) != "old-bin" {
		t.Fatalf("expected rolled-back binary 'old-bin', got %q", got)
	}

	// 9. buildRelaunchArgs preserves safe flags and drops internal/one-shot flags
	gotArgs := buildRelaunchArgs([]string{"-tray", "-ui", "127.0.0.1:10819", "-ui-window", "-ui-url", "http://x", "-restore-dns", "-relaunch", "-minimized"})
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"-tray", "-ui 127.0.0.1:10819", "-minimized", "-relaunch"} {
		if !strings.Contains(joined, want) {
			t.Errorf("buildRelaunchArgs missing %q in %q", want, joined)
		}
	}
	for _, drop := range []string{"-ui-window", "-ui-url", "http://x", "-restore-dns"} {
		if strings.Contains(joined, drop) {
			t.Errorf("buildRelaunchArgs should drop %q from %q", drop, joined)
		}
	}
}
