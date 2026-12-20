package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractToIdempotentAndPreservesUserFiles(t *testing.T) {
	dir := t.TempDir()
	userFile := filepath.Join(dir, "lists", "list-exclude-user.txt")
	if err := os.MkdirAll(filepath.Dir(userFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userFile, []byte("custom.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ExtractTo(dir); err != nil {
		t.Fatalf("first ExtractTo failed: %v", err)
	}
	for _, rel := range requiredFiles {
		if _, err := os.Stat(filepath.Join(dir, rel)); err != nil {
			t.Fatalf("expected extracted file %s: %v", rel, err)
		}
	}
	excl, err := os.ReadFile(filepath.Join(dir, "lists", "list-exclude.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dom := range []string{"twitch.tv", "live-video.net", "steamstatic.com", "steamcontent.com", "steampipe.akamaized.net", "epicgamescdn.com"} {
		if !strings.Contains(string(excl), dom) {
			t.Errorf("embedded list-exclude.txt missing %q", dom)
		}
	}

	// Second call must hit stamp fast path and preserve user file
	if err := ExtractTo(dir); err != nil {
		t.Fatalf("second ExtractTo failed: %v", err)
	}
	gotUser, err := os.ReadFile(userFile)
	if err != nil || string(gotUser) != "custom.example.com\n" {
		t.Fatalf("user file was not preserved: %q err=%v", string(gotUser), err)
	}
}
