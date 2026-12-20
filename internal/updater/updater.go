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
	"strconv"
	"strings"
	"time"
)

// CurrentVersion is the semantic version of this Kordon binary.
const CurrentVersion = "1.0.0"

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

	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Kordon/"+CurrentVersion)

	client := &http.Client{Timeout: 8 * time.Second}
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
	_ = os.Remove(currentExe + ".old")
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
