package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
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

func TestCheckLatestAndDownloadVerifySHA256(t *testing.T) {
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
