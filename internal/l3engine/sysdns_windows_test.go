//go:build windows

package l3engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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
	orig := dnsCmdRunner
	dnsCmdRunner = func(_ context.Context, _ time.Duration, exe string, args ...string) ([]byte, error) {
		t.Fatalf("unexpected system DNS command invocation in unit test: %s %v", exe, args)
		return nil, errors.New("blocked in unit test")
	}
	defer func() { dnsCmdRunner = orig }()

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

func TestDNSRestoreFastSkipsPowerShellAndPropagatesErrors(t *testing.T) {
	orig := dnsCmdRunner
	defer func() { dnsCmdRunner = orig }()

	dir := t.TempDir()
	bPath := filepath.Join(dir, "dns-backup.json")
	b := &DNSBackup{
		InterfaceIndex:  3,
		InterfaceAlias:  "Ethernet",
		PrevIPv4Servers: []string{"1.1.1.1"},
		PrevIPv6Servers: []string{"2606:4700:4700::1111"},
		IPv6Modified:    true,
		backupPath:      bPath,
	}
	if err := saveDNSBackup(bPath, b); err != nil {
		t.Fatalf("saveDNSBackup: %v", err)
	}

	var calls []string
	fail := true
	dnsCmdRunner = func(_ context.Context, _ time.Duration, exe string, args ...string) ([]byte, error) {
		calls = append(calls, exe+" "+strings.Join(args, " "))
		if fail {
			return []byte("access denied"), errors.New("exit status 1")
		}
		return []byte("ok"), nil
	}

	// 1. Failing netsh returns error AND keeps backup file on disk.
	if err := b.RestoreFast(context.Background()); err == nil {
		t.Fatalf("expected RestoreFast error when netsh fails")
	}
	if _, err := os.Stat(bPath); err != nil {
		t.Fatalf("expected backup file preserved after failed RestoreFast, err=%v", err)
	}
	for _, c := range calls {
		if strings.Contains(strings.ToLower(c), "powershell") {
			t.Fatalf("RestoreFast must never invoke powershell.exe, got: %s", c)
		}
	}

	// 2. Successful RestoreFast invokes only netsh.exe and deletes backup file.
	calls = nil
	fail = false
	if err := b.RestoreFast(context.Background()); err != nil {
		t.Fatalf("expected RestoreFast success, got %v", err)
	}
	if len(calls) == 0 {
		t.Fatalf("expected netsh.exe invocations during RestoreFast")
	}
	for _, c := range calls {
		if strings.Contains(strings.ToLower(c), "powershell") {
			t.Fatalf("RestoreFast must never invoke powershell.exe, got: %s", c)
		}
	}
	if _, err := os.Stat(bPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file deleted after successful RestoreFast, stat err=%v", err)
	}
}

func TestParseValidDNSAddrScopedIPv6(t *testing.T) {
	for _, ok := range []string{"1.1.1.1", "8.8.4.4", "2606:4700:4700::1111", "fe80::1%12"} {
		if _, valid := parseValidDNSAddr(ok); !valid {
			t.Errorf("expected parseValidDNSAddr(%q) == true", ok)
		}
	}
	for _, bad := range []string{"", "1.1.1.1; rm -rf", "';whoami", "not-an-ip"} {
		if _, valid := parseValidDNSAddr(bad); valid {
			t.Errorf("expected parseValidDNSAddr(%q) == false", bad)
		}
	}
}
