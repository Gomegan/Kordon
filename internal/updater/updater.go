package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CurrentVersion is the semantic version of this Kordon binary.
const CurrentVersion = "1.4.1"

// ReleaseRepo is the GitHub "owner/repo" slug queried for updates (override at build time with:
// -ldflags "-X kordon/internal/updater.ReleaseRepo=owner/repo"). Empty disables network checks cleanly.
var ReleaseRepo = "Gomegan/Kordon"

// UpdateInfo describes the latest release check outcome.
type UpdateInfo struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	Notes           string `json:"notes,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Configured      bool   `json:"configured"`
}

type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Body    string        `json:"body"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// IsConfigured reports whether a GitHub Releases repository is wired into this build.
func IsConfigured() bool {
	return strings.TrimSpace(ReleaseRepo) != ""
}

// CheckLatest checks GitHub Releases for a newer Kordon.exe binary (plus optional SHA256SUMS.txt).
func CheckLatest(ctx context.Context) (*UpdateInfo, error) {
	return checkLatestFromURL(ctx, "https://api.github.com/repos/"+strings.TrimSpace(ReleaseRepo)+"/releases/latest")
}

func checkLatestFromURL(ctx context.Context, apiURL string) (*UpdateInfo, error) {
	if !IsConfigured() && strings.HasPrefix(apiURL, "https://api.github.com/repos//") {
		return &UpdateInfo{
			CurrentVersion: CurrentVersion,
			Configured:     false,
		}, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Kordon/"+CurrentVersion)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api status %d", resp.StatusCode)
	}

	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return nil, err
	}

	info := &UpdateInfo{
		CurrentVersion:  CurrentVersion,
		LatestVersion:   strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v"),
		ReleaseURL:      rel.HTMLURL,
		Notes:           strings.TrimSpace(rel.Body),
		Configured:      true,
		UpdateAvailable: isNewerVersion(CurrentVersion, rel.TagName),
	}

	var exeName, sumsURL string
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if strings.HasSuffix(lower, ".exe") && info.DownloadURL == "" {
			info.DownloadURL = a.BrowserDownloadURL
			exeName = a.Name
		} else if lower == "sha256sums.txt" || strings.HasSuffix(lower, "sha256sums.txt") {
			sumsURL = a.BrowserDownloadURL
		}
	}

	if sumsURL != "" && exeName != "" {
		sum, err := fetchExpectedSHA256(reqCtx, client, sumsURL, exeName)
		if err != nil {
			return nil, fmt.Errorf("fetch SHA256SUMS.txt: %w", err)
		}
		info.SHA256 = sum
	}
	return info, nil
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, sumsURL, targetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sumsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Kordon/"+CurrentVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("sha256sums status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return "", err
	}
	return parseSHA256Sums(string(body), targetName)
}

func parseSHA256Sums(content, targetName string) (string, error) {
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		hash := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(hash) == 64 && strings.EqualFold(name, targetName) {
			if _, err := hex.DecodeString(hash); err == nil {
				return hash, nil
			}
		}
	}
	return "", errors.New("matching checksum not found")
}

const maxUpdateBytes int64 = 100 << 20

var (
	errSHA256Mismatch = errors.New("SHA-256 mismatch")
	errSHA256Missing  = errors.New("отсутствует или повреждена контрольная сумма SHA-256 релиза")
)

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

var (
	parallelChunkSize      int64 = 1 << 20 // 1 MiB per HTTP Range chunk
	parallelMinFileSize    int64 = 2 << 20 // enable multi-stream when total >= 2 MiB
	parallelWorkers              = 6       // 6 independent HTTP/1.1 TCP sockets (distinct ECMP branches)
	parallelFastAbortAfter       = 2500 * time.Millisecond
	parallelStallTimeout         = 3500 * time.Millisecond
	parallelMaxChunkTries        = 4
	parallelFastThreshold  int64 = 350 * 1024 // 350 KB/s marks the ISP line as fast so slow ECMP branches abort early
)

// DownloadAndVerify downloads the update binary to destPath and verifies SHA-256 when provided.
// For files >= 2 MiB on servers supporting HTTP Range (e.g. GitHub Releases / Fastly), it uses
// 4 independent non-HTTP/2, non-keepalive TCP streams with adaptive slow-ECMP-branch retry so
// throttled ISP transit branches (~50-200 KB/s) do not stall the update.
func DownloadAndVerify(ctx context.Context, info *UpdateInfo, destPath string) error {
	if info == nil || info.DownloadURL == "" {
		return errors.New("download URL is empty")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	expectedSHA := strings.ToLower(strings.TrimSpace(info.SHA256))
	if !isValidSHA256Hex(expectedSHA) {
		return errSHA256Missing
	}
	tmp := destPath + ".part"
	startTime := time.Now()

	// Probe redirect target, Range support, and exact file size with a 1-byte Range request.
	// Timeout: 0 so a full HTTP 200 non-Range stream body relies on ResponseHeaderTimeout (7s) and reqCtx (120s).
	probeClient := newFreshHTTP11Client(0)
	defer probeClient.CloseIdleConnections()
	probeReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, info.DownloadURL, nil)
	if err != nil {
		return err
	}
	probeReq.Header.Set("User-Agent", "Kordon/"+CurrentVersion)
	probeReq.Header.Set("Range", "bytes=0-0")

	probeResp, err := probeClient.Do(probeReq)
	if err == nil {
		finalURL := probeResp.Request.URL.String()
		switch probeResp.StatusCode {
		case http.StatusOK:
			// Server does not support Range: stream this already-open response directly (zero wasted round-trip).
			defer probeResp.Body.Close()
			return streamResponseToVerifiedFile(probeResp.Body, expectedSHA, tmp, destPath, startTime)
		case http.StatusPartialContent:
			totalSize, ok := parseTotalSizeFromContentRange(probeResp.Header.Get("Content-Range"))
			_, _ = io.Copy(io.Discard, io.LimitReader(probeResp.Body, 64))
			probeResp.Body.Close()
			if ok && totalSize >= parallelMinFileSize && totalSize <= maxUpdateBytes {
				if perr := downloadParallelRange(reqCtx, finalURL, totalSize, expectedSHA, tmp, destPath, startTime); perr == nil {
					return nil
				} else if reqCtx.Err() != nil || errors.Is(perr, errSHA256Mismatch) {
					return perr
				}
				// Graceful fallback to single-stream if parallel download encounters an unexpected server quirk.
				_ = os.Remove(tmp)
			}
		default:
			probeResp.Body.Close()
		}
	}

	return downloadSingleStream(reqCtx, info.DownloadURL, expectedSHA, tmp, destPath, startTime)
}

func newWorkerHTTP11Client(timeout time.Duration, keepAlive bool) *http.Client {
	ka := time.Duration(-1)
	if keepAlive {
		ka = 30 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   6 * time.Second,
				KeepAlive: ka,
			}).DialContext,
			// Disable HTTP/2 coalescing so every worker owns a dedicated TCP socket + src_port (ECMP branch).
			// Fast workers keep their proven clean TCP socket alive across chunks; slow workers evict & replace it.
			ForceAttemptHTTP2:     false,
			TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
			DisableKeepAlives:     !keepAlive,
			MaxIdleConns:          2,
			MaxIdleConnsPerHost:   1,
			MaxConnsPerHost:       1,
			TLSHandshakeTimeout:   6 * time.Second,
			ResponseHeaderTimeout: 7 * time.Second,
		},
	}
}

func newFreshHTTP11Client(timeout time.Duration) *http.Client {
	return newWorkerHTTP11Client(timeout, false)
}

func parseTotalSizeFromContentRange(hdr string) (int64, bool) {
	// Standard format: "bytes 0-0/12224512"
	idx := strings.LastIndexByte(hdr, '/')
	if idx < 0 || idx+1 >= len(hdr) {
		return 0, false
	}
	raw := strings.TrimSpace(hdr[idx+1:])
	if raw == "" || raw == "*" {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func downloadSingleStream(ctx context.Context, url, expectedSHA, tmp, destPath string, startTime time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Kordon/"+CurrentVersion)
	resp, err := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download status %d", resp.StatusCode)
	}
	return streamResponseToVerifiedFile(resp.Body, expectedSHA, tmp, destPath, startTime)
}

func streamResponseToVerifiedFile(r io.Reader, expectedSHA, tmp, destPath string, startTime time.Time) error {
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, maxUpdateBytes))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if !isValidSHA256Hex(expectedSHA) {
		_ = os.Remove(tmp)
		return errSHA256Missing
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: got %s, want %s", errSHA256Mismatch, got, expectedSHA)
	}
	if err := os.Rename(tmp, destPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	elapsed := time.Since(startTime).Seconds()
	if elapsed > 0 && written >= 1<<20 {
		log.Printf("[updater] загрузка завершена: %.2f МБ за %.1f с (%.2f МБ/с, 1 поток)",
			float64(written)/(1<<20), elapsed, (float64(written)/(1<<20))/elapsed)
	}
	return nil
}

type rangeChunk struct {
	index   int
	start   int64
	end     int64 // inclusive
	attempt int
}

func downloadParallelRange(ctx context.Context, finalURL string, totalSize int64, expectedSHA, tmp, destPath string, startTime time.Time) error {
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if err := f.Truncate(totalSize); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}

	chunkSize := parallelChunkSize
	if chunkSize <= 0 {
		chunkSize = 1 << 20
	}
	var chunks []rangeChunk
	for off, idx := int64(0), 0; off < totalSize; off, idx = off+chunkSize, idx+1 {
		end := off + chunkSize - 1
		if end >= totalSize {
			end = totalSize - 1
		}
		chunks = append(chunks, rangeChunk{index: idx, start: off, end: end})
	}

	workers := parallelWorkers
	if workers < 1 {
		workers = 1
	}
	if len(chunks) < workers {
		workers = len(chunks)
	}
	maxTries := parallelMaxChunkTries
	if maxTries < 1 {
		maxTries = 1
	}

	dlCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	// Bounded work queue of capacity len(chunks): re-queueing an aborted slow chunk can never block
	// because at most len(chunks) chunks exist in flight or queued simultaneously.
	jobs := make(chan rangeChunk, len(chunks))
	for _, c := range chunks {
		jobs <- c
	}

	var (
		fileMu       sync.Mutex
		errMu        sync.Mutex
		firstErr     error
		remaining    atomic.Int32
		fastObserved atomic.Bool
		ecmpRetries  atomic.Int32
		closeOnce    sync.Once
		wg           sync.WaitGroup
	)
	remaining.Store(int32(len(chunks)))
	closeJobs := func() {
		closeOnce.Do(func() { close(jobs) })
	}
	setErr := func(e error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
		}
		errMu.Unlock()
		cancelAll()
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Each worker keeps its own dedicated HTTP/1.1 Keep-Alive TCP socket when fast,
			// and immediately destroys/replaces it when it lands on a slow ECMP branch!
			client := newWorkerHTTP11Client(45*time.Second, true)
			defer func() {
				if client != nil {
					client.CloseIdleConnections()
				}
			}()

			for {
				var (
					c  rangeChunk
					ok bool
				)
				select {
				case <-dlCtx.Done():
					return
				case c, ok = <-jobs:
					if !ok {
						return
					}
				}
				if dlCtx.Err() != nil {
					return
				}
				isFinal := c.attempt >= maxTries-1
				data, err := fetchSingleRangeChunk(dlCtx, client, finalURL, c, &fastObserved, isFinal)
				if err != nil {
					if dlCtx.Err() != nil {
						return
					}
					// Evict this worker's slow/broken TCP socket so the next chunk gets a brand-new src_port (ECMP branch).
					client.CloseIdleConnections()
					client = newWorkerHTTP11Client(45*time.Second, true)

					if !isFinal {
						ecmpRetries.Add(1)
						c.attempt++
						// Re-enqueue so any already-proven fast worker can immediately grab and finish this chunk!
						select {
						case jobs <- c:
						case <-dlCtx.Done():
							return
						}
						continue
					}
					setErr(fmt.Errorf("chunk %d (%d-%d) failed: %w", c.index, c.start, c.end, err))
					return
				}

				fileMu.Lock()
				_, werr := f.WriteAt(data, c.start)
				fileMu.Unlock()
				if werr != nil {
					setErr(werr)
					return
				}
				if remaining.Add(-1) == 0 {
					closeJobs()
				}
			}
		}()
	}
	wg.Wait()

	rem := remaining.Load()
	if firstErr != nil || dlCtx.Err() != nil || rem != 0 {
		_ = f.Close()
		_ = os.Remove(tmp)
		if firstErr != nil {
			return firstErr
		}
		if dlCtx.Err() != nil {
			return dlCtx.Err()
		}
		return fmt.Errorf("неполная загрузка: осталось %d фрагментов", rem)
	}

	// Verify exact size and full on-disk SHA-256 before moving into place.
	if st, serr := f.Stat(); serr != nil || st.Size() != totalSize {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("incomplete parallel download: size mismatch")
	}
	if _, serr := f.Seek(0, io.SeekStart); serr != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return serr
	}
	h := sha256.New()
	if _, cerr := io.Copy(h, f); cerr != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return cerr
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	if !isValidSHA256Hex(expectedSHA) {
		_ = os.Remove(tmp)
		return errSHA256Missing
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != expectedSHA {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: got %s, want %s", errSHA256Mismatch, got, expectedSHA)
	}
	if err := os.Rename(tmp, destPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	elapsed := time.Since(startTime).Seconds()
	if elapsed > 0 {
		log.Printf("[updater] загрузка завершена: %.2f МБ за %.1f с (%.2f МБ/с, потоков: %d, переключений ECMP: %d)",
			float64(totalSize)/(1<<20), elapsed, (float64(totalSize)/(1<<20))/elapsed, workers, ecmpRetries.Load())
	}
	return nil
}

func fetchSingleRangeChunk(parentCtx context.Context, client *http.Client, finalURL string, c rangeChunk, fastObserved *atomic.Bool, isFinalAttempt bool) ([]byte, error) {
	expectedLen := int(c.end - c.start + 1)
	hardTimeout := 45 * time.Second
	if !isFinalAttempt {
		hardTimeout = 15 * time.Second
	}

	chunkCtx, cancel := context.WithTimeout(parentCtx, hardTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(chunkCtx, http.MethodGet, finalURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Kordon/"+CurrentVersion)
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", c.start, c.end))

	started := time.Now()
	var (
		lastByteUnixNano atomic.Int64
		bytesGot         atomic.Int64
		abortedSlow      atomic.Bool
	)
	lastByteUnixNano.Store(started.UnixNano())

	doneWatch := make(chan struct{})
	watchDone := make(chan struct{})
	if !isFinalAttempt {
		fastAbort := parallelFastAbortAfter
		stallTimeout := parallelStallTimeout
		go func() {
			defer close(watchDone)
			tickInterval := 200 * time.Millisecond
			if fastAbort > 0 && fastAbort/4 < tickInterval {
				tickInterval = fastAbort / 4
				if tickInterval < 20*time.Millisecond {
					tickInterval = 20 * time.Millisecond
				}
			}
			ticker := time.NewTicker(tickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-doneWatch:
					return
				case <-chunkCtx.Done():
					return
				case now := <-ticker.C:
					elapsed := now.Sub(started)
					sinceLast := time.Duration(now.UnixNano() - lastByteUnixNano.Load())
					got := bytesGot.Load()

					// 1. Complete connection stall (no bytes arriving) -> evict socket & re-queue.
					if stallTimeout > 0 && sinceLast > stallTimeout {
						abortedSlow.Store(true)
						cancel()
						return
					}
					// 2. Adaptive ECMP slow-branch eviction: another worker proved the line is fast,
					//    but this socket is crawling (< 220 KB/s after fastAbort) -> evict & re-queue!
					if fastObserved.Load() && fastAbort > 0 && elapsed > fastAbort {
						bps := float64(got) / elapsed.Seconds()
						if bps < 220*1024 {
							abortedSlow.Store(true)
							cancel()
							return
						}
					}
					// 3. Even before fastObserved is set, abort severely throttled branches (< 100 KB/s after 2x fastAbort).
					if fastAbort > 0 && elapsed > fastAbort*2 {
						bps := float64(got) / elapsed.Seconds()
						if bps < 100*1024 {
							abortedSlow.Store(true)
							cancel()
							return
						}
					}
				}
			}
		}()
	} else {
		close(watchDone)
	}
	defer func() {
		close(doneWatch)
		<-watchDone
	}()

	resp, err := client.Do(req)
	if err != nil {
		if abortedSlow.Load() {
			return nil, errors.New("slow ECMP branch aborted")
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("expected HTTP 206, got %d", resp.StatusCode)
	}

	buf := bytes.NewBuffer(make([]byte, 0, expectedLen))
	tmpRead := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(tmpRead)
		if n > 0 {
			buf.Write(tmpRead[:n])
			bytesGot.Add(int64(n))
			lastByteUnixNano.Store(time.Now().UnixNano())
			if buf.Len() > expectedLen {
				return nil, fmt.Errorf("chunk overflow: got %d > %d", buf.Len(), expectedLen)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			if abortedSlow.Load() {
				return nil, errors.New("slow ECMP branch aborted")
			}
			return nil, rerr
		}
	}

	if buf.Len() != expectedLen {
		return nil, fmt.Errorf("short chunk read: got %d, want %d", buf.Len(), expectedLen)
	}

	elapsed := time.Since(started).Seconds()
	if elapsed > 0 && int64(float64(expectedLen)/elapsed) >= parallelFastThreshold {
		fastObserved.Store(true)
	}
	return buf.Bytes(), nil
}

// ApplyExeSwap replaces currentExe on Windows by renaming the running binary aside to ".old"
// and moving newExe into place.
func ApplyExeSwap(currentExe, newExe string) error {
	oldPath := currentExe + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(currentExe, oldPath); err != nil {
		return fmt.Errorf("move current binary aside: %w", err)
	}
	if err := os.Rename(newExe, currentExe); err != nil {
		_ = os.Rename(oldPath, currentExe)
		return fmt.Errorf("place new binary: %w", err)
	}
	return nil
}

// CleanupOldBinary removes any leftover ".old" binary from a previous self-update.
func CleanupOldBinary(currentExe string) {
	if currentExe == "" {
		return
	}
	oldPath := currentExe + ".old"
	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		// Previous process may still be releasing its file handle right after relaunch; retry briefly.
		go func() {
			for i := 0; i < 6; i++ {
				time.Sleep(500 * time.Millisecond)
				if rerr := os.Remove(oldPath); rerr == nil || os.IsNotExist(rerr) {
					return
				}
			}
		}()
	}
}

// RelaunchSelf starts the newly swapped Kordon binary in detached mode with the -relaunch flag
// so it waits cleanly for the old process to release its single-instance mutex and inherits elevation.
func RelaunchSelf(exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		return errors.New("executable path is empty")
	}
	cmd := exec.Command(exePath, "-relaunch")
	return cmd.Start()
}

// StatusSnapshot is the thread-safe update state embedded into /api/status for instant UI notifications.
type StatusSnapshot struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	Notes           string `json:"notes,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Configured      bool   `json:"configured"`
	Checked         bool   `json:"checked"`
	Checking        bool   `json:"checking"`
	CheckedAt       string `json:"checked_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

// Monitor caches GitHub Release check state and runs automatic startup/periodic background checks.
type Monitor struct {
	mu      sync.RWMutex
	checkMu sync.Mutex
	snap    StatusSnapshot
	checkFn func(context.Context) (*UpdateInfo, error)
}

// NewMonitor initializes an update monitor bound to CurrentVersion and ReleaseRepo.
func NewMonitor() *Monitor {
	return &Monitor{
		snap: StatusSnapshot{
			CurrentVersion: CurrentVersion,
			Configured:     IsConfigured(),
		},
		checkFn: CheckLatest,
	}
}

// Status returns a snapshot of the most recent update check result.
func (m *Monitor) Status() StatusSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.snap
	s.CurrentVersion = CurrentVersion
	s.Configured = IsConfigured()
	return s
}

// CheckNow executes a live check against GitHub Releases and updates the cached status snapshot.
func (m *Monitor) CheckNow(ctx context.Context) (*UpdateInfo, error) {
	m.checkMu.Lock()
	defer m.checkMu.Unlock()

	m.mu.Lock()
	m.snap.Checking = true
	m.snap.Configured = IsConfigured()
	m.snap.CurrentVersion = CurrentVersion
	m.mu.Unlock()

	fn := m.checkFn
	if fn == nil {
		fn = CheckLatest
	}
	info, err := fn(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.Checking = false
	m.snap.Checked = true
	m.snap.CheckedAt = time.Now().Format(time.RFC3339)
	if err != nil {
		m.snap.LastError = err.Error()
		return nil, err
	}
	m.snap.LastError = ""
	if info != nil {
		m.snap.CurrentVersion = info.CurrentVersion
		m.snap.LatestVersion = info.LatestVersion
		m.snap.DownloadURL = info.DownloadURL
		m.snap.ReleaseURL = info.ReleaseURL
		m.snap.Notes = info.Notes
		m.snap.SHA256 = info.SHA256
		m.snap.UpdateAvailable = info.UpdateAvailable
		m.snap.Configured = info.Configured
	}
	return info, nil
}

// RunAutoCheck checks for updates shortly after startup (with one retry on transient network warmup)
// and re-checks periodically while Kordon runs in the background.
func (m *Monitor) RunAutoCheck(ctx context.Context, initialDelay, retryDelay, interval time.Duration, logf func(string, ...any)) {
	if !IsConfigured() {
		return
	}
	emit := func(format string, args ...any) {
		if logf != nil {
			logf(format, args...)
		}
	}

	wait := func(d time.Duration) bool {
		if d <= 0 {
			return ctx.Err() == nil
		}
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		}
	}

	if !wait(initialDelay) {
		return
	}

	runOnce := func(allowRetry bool) {
		info, err := m.CheckNow(ctx)
		if err != nil && allowRetry && retryDelay > 0 && ctx.Err() == nil {
			if !wait(retryDelay) {
				return
			}
			info, err = m.CheckNow(ctx)
		}
		if err != nil {
			emit("[updater] автопроверка обновлений не удалась: %v", err)
			return
		}
		if info != nil && info.UpdateAvailable {
			emit("[updater] доступна новая версия Kordon v%s (текущая v%s)", info.LatestVersion, info.CurrentVersion)
		} else if info != nil && info.Configured {
			emit("[updater] установлена актуальная версия Kordon v%s", info.CurrentVersion)
		}
	}

	runOnce(true)
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce(false)
		}
	}
}

func isNewerVersion(cur, latest string) bool {
	c := parseSemver(cur)
	l := parseSemver(latest)
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func parseSemver(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	var out [3]int
	parts := strings.Split(v, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}
