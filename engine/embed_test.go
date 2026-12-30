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
	man, err := buildEmbeddedManifest()
	if err != nil {
		t.Fatalf("buildEmbeddedManifest: %v", err)
	}
	for rel := range man.hashes {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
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

	// Second call must hit stamp+SHA-256 fast path and preserve user file
	if err := ExtractTo(dir); err != nil {
		t.Fatalf("second ExtractTo failed: %v", err)
	}
	gotUser, err := os.ReadFile(userFile)
	if err != nil || string(gotUser) != "custom.example.com\n" {
		t.Fatalf("user file was not preserved: %q err=%v", string(gotUser), err)
	}

	// Planted decoy DLL in bin/ and rogue Lua script in lua/ must be purged; tampered file repaired.
	rogueDLL := filepath.Join(dir, "bin", "wlanapi.dll")
	rogueLua := filepath.Join(dir, "lua", "evil.lua")
	if err := os.WriteFile(rogueDLL, []byte("evil-dll"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rogueLua, []byte("os.execute('calc')"), 0o644); err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(dir, "lists", "list-general.txt")
	if err := os.WriteFile(tampered, []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ExtractTo(dir); err != nil {
		t.Fatalf("repair ExtractTo failed: %v", err)
	}
	if _, err := os.Stat(rogueDLL); !os.IsNotExist(err) {
		t.Fatalf("expected rogue DLL %s purged", rogueDLL)
	}
	if _, err := os.Stat(rogueLua); !os.IsNotExist(err) {
		t.Fatalf("expected rogue Lua %s purged", rogueLua)
	}
	gotSum, err := hashDiskFileNoReparse(tampered)
	if err != nil || gotSum != man.hashes["lists/list-general.txt"] {
		t.Fatalf("expected tampered list-general.txt repaired to embedded SHA-256")
	}
}
