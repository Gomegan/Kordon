//go:build windows

package l3engine

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSaveAndLoadDNSBackupRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kordon-dns-backup.json")

	orig := &DNSBackup{
		InterfaceIndex:  3,
		InterfaceAlias:  "Ethernet",
		PrevIPv4Servers: []string{"1.1.1.1", "8.8.8.8"},
		PrevIPv6Servers: []string{"2606:4700:4700::1111"},
		IPv6Modified:    true,
	}
	if err := saveDNSBackup(path, orig); err != nil {
		t.Fatalf("saveDNSBackup failed: %v", err)
	}
	loaded, err := loadDNSBackup(path)
	if err != nil {
		t.Fatalf("loadDNSBackup failed: %v", err)
	}
	if loaded.InterfaceIndex != orig.InterfaceIndex ||
		loaded.InterfaceAlias != orig.InterfaceAlias ||
		loaded.IPv6Modified != orig.IPv6Modified ||
		!reflect.DeepEqual(loaded.PrevIPv4Servers, orig.PrevIPv4Servers) ||
		!reflect.DeepEqual(loaded.PrevIPv6Servers, orig.PrevIPv6Servers) ||
		loaded.backupPath != path {
		t.Fatalf("loaded backup mismatch: got=%+v want=%+v", loaded, orig)
	}

	// Verify atomic overwrite via MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH) preserves updated content.
	updated := &DNSBackup{
		InterfaceIndex:  7,
		InterfaceAlias:  "Wi-Fi",
		PrevIPv4Servers: []string{"9.9.9.9"},
		IPv6Modified:    false,
	}
	if err := saveDNSBackup(path, updated); err != nil {
		t.Fatalf("saveDNSBackup overwrite failed: %v", err)
	}
	loaded2, err := loadDNSBackup(path)
	if err != nil {
		t.Fatalf("loadDNSBackup after overwrite failed: %v", err)
	}
	if loaded2.InterfaceIndex != 7 || loaded2.InterfaceAlias != "Wi-Fi" || loaded2.IPv6Modified || !reflect.DeepEqual(loaded2.PrevIPv4Servers, []string{"9.9.9.9"}) {
		t.Fatalf("overwritten backup mismatch: %+v", loaded2)
	}
	// Ensure no leftover .tmp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "kordon-dns-backup.json" {
		t.Fatalf("unexpected temp files left behind: %+v", entries)
	}
}

func TestRestoreSavedDNSIfPresentMissingOrCorrupt(t *testing.T) {
	dir := t.TempDir()
	if RestoreSavedDNSIfPresent("") {
		t.Fatalf("expected false for empty path")
	}
	if RestoreSavedDNSIfPresent(filepath.Join(dir, "missing.json")) {
		t.Fatalf("expected false for missing backup")
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if RestoreSavedDNSIfPresent(corrupt) {
		t.Fatalf("expected false for corrupt backup")
	}
	emptyAlias := filepath.Join(dir, "empty-alias.json")
	if err := os.WriteFile(emptyAlias, []byte(`{"interface_index":3,"interface_alias":""}`), 0o600); err != nil {
		t.Fatalf("write empty-alias file: %v", err)
	}
	if RestoreSavedDNSIfPresent(emptyAlias) {
		t.Fatalf("expected false for invalid backup with empty alias")
	}
}
