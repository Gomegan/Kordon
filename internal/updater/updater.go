package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CurrentVersion is the semantic version of this Kordon binary.
const CurrentVersion = "1.0.1"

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
		if sum, err := fetchExpectedSHA256(reqCtx, client, sumsURL, exeName); err == nil {
			info.SHA256 = sum
		}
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

// DownloadAndVerify streams the update binary to destPath and verifies SHA-256 when provided.
func DownloadAndVerify(ctx context.Context, info *UpdateInfo, destPath string) error {
	if info == nil || info.DownloadURL == "" {
		return errors.New("download URL is empty")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, info.DownloadURL, nil)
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

	tmp := destPath + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 100<<20))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}

	if expected := strings.ToLower(strings.TrimSpace(info.SHA256)); expected != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if got != expected {
			_ = os.Remove(tmp)
			return fmt.Errorf("SHA-256 mismatch: got %s, want %s", got, expected)
		}
	}
	return os.Rename(tmp, destPath)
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
