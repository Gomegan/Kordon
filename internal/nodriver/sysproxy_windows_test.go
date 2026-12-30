//go:build windows

package nodriver

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
)

func TestIsDeadLoopbackProxyServer(t *testing.T) {
	// 1. Live loopback listener -> NOT dead (false)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	liveAddr := ln.Addr().String()
	defer ln.Close()
	if isDeadLoopbackProxyServer(liveAddr) {
		t.Fatalf("expected live loopback proxy %s not to be flagged dead", liveAddr)
	}
	if isDeadLoopbackProxyServer("http=" + liveAddr + ";https=" + liveAddr) {
		t.Fatalf("expected live multi-proto loopback proxy not to be flagged dead")
	}

	// 2. Closed loopback port -> dead (true)
	lnClosed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	closedAddr := lnClosed.Addr().String()
	_ = lnClosed.Close()
	if !isDeadLoopbackProxyServer(closedAddr) {
		t.Fatalf("expected closed loopback proxy %s to be flagged dead", closedAddr)
	}
	if !isDeadLoopbackProxyServer("http=" + closedAddr + ";https=" + closedAddr) {
		t.Fatalf("expected closed multi-proto loopback proxy to be flagged dead")
	}

	// 3. Non-loopback corporate proxy -> NEVER treated as dead loopback (false)
	if isDeadLoopbackProxyServer("10.0.0.1:8080") {
		t.Fatalf("expected non-loopback proxy 10.0.0.1:8080 not to be flagged dead")
	}
	if isDeadLoopbackProxyServer("") {
		t.Fatalf("expected empty proxy server not to be flagged dead")
	}
}

type fakeProxyRegStore struct {
	dwords  map[string]uint32
	strings map[string]string
	failKey string
	notifyN int
}

func newFakeProxyRegStore() *fakeProxyRegStore {
	return &fakeProxyRegStore{
		dwords:  map[string]uint32{},
		strings: map[string]string{},
	}
}

func (f *fakeProxyRegStore) GetDWord(name string) (uint32, bool, error) {
	v, ok := f.dwords[name]
	return v, ok, nil
}
func (f *fakeProxyRegStore) GetString(name string) (string, bool, error) {
	v, ok := f.strings[name]
	return v, ok, nil
}
func (f *fakeProxyRegStore) SetDWord(name string, val uint32) error {
	if f.failKey == name {
		return errors.New("injected dword write failure")
	}
	f.dwords[name] = val
	return nil
}
func (f *fakeProxyRegStore) SetString(name, val string) error {
	if f.failKey == name {
		return errors.New("injected string write failure")
	}
	f.strings[name] = val
	return nil
}
func (f *fakeProxyRegStore) Delete(name string) error {
	delete(f.dwords, name)
	delete(f.strings, name)
	return nil
}
func (f *fakeProxyRegStore) Notify() { f.notifyN++ }
func (f *fakeProxyRegStore) Close()  {}

func TestEnableAndRestoreSystemProxyWithFakeStore(t *testing.T) {
	dir := t.TempDir()
	bPath := filepath.Join(dir, "proxy-backup.json")

	// 1. Full enable -> AppliedAddr saved -> restore reverts exact prior values & deletes backup.
	store := newFakeProxyRegStore()
	store.dwords["ProxyEnable"] = 0
	store.strings["ProxyServer"] = "corp.proxy:8080"
	store.strings["ProxyOverride"] = "*.internal"

	pb, err := enableSystemProxyWithStore(store, "127.0.0.1:10808", bPath)
	if err != nil {
		t.Fatalf("enableSystemProxyWithStore: %v", err)
	}
	if pb.AppliedAddr != "127.0.0.1:10808" || store.dwords["ProxyEnable"] != 1 || store.strings["ProxyServer"] != "127.0.0.1:10808" {
		t.Fatalf("unexpected enabled state: pb=%+v store=%+v", pb, store)
	}
	if err := pb.restoreWithStore(store, false); err != nil {
		t.Fatalf("restoreWithStore: %v", err)
	}
	if store.dwords["ProxyEnable"] != 0 || store.strings["ProxyServer"] != "corp.proxy:8080" || store.strings["ProxyOverride"] != "*.internal" {
		t.Fatalf("registry not restored cleanly: %+v", store)
	}
	if _, err := loadProxyBackup(bPath); err == nil {
		t.Fatalf("expected backup removed after clean restore")
	}

	// 2. Partial write failure on ProxyEnable rolls back ProxyServer/ProxyOverride and deletes orphan backup.
	store2 := newFakeProxyRegStore()
	store2.dwords["ProxyEnable"] = 0
	store2.strings["ProxyServer"] = "orig:3128"
	store2.failKey = "ProxyEnable"
	if _, err := enableSystemProxyWithStore(store2, "127.0.0.1:10808", bPath); err == nil {
		t.Fatalf("expected SetDWord(ProxyEnable) failure")
	}
	if store2.strings["ProxyServer"] != "orig:3128" {
		t.Fatalf("expected rollbackPartial to restore ProxyServer, got %q", store2.strings["ProxyServer"])
	}
	if _, err := loadProxyBackup(bPath); err == nil {
		t.Fatalf("expected orphan backup deleted after rollbackPartial")
	}

	// 3. External change detection: if Ambi changed ProxyServer, restore MUST NOT overwrite it.
	store3 := newFakeProxyRegStore()
	pb3, err := enableSystemProxyWithStore(store3, "127.0.0.1:10808", bPath)
	if err != nil {
		t.Fatalf("enable #3: %v", err)
	}
	store3.strings["ProxyServer"] = "127.0.0.1:17808"
	if err := pb3.restoreWithStore(store3, true); err != nil {
		t.Fatalf("restore #3: %v", err)
	}
	if store3.strings["ProxyServer"] != "127.0.0.1:17808" {
		t.Fatalf("restore overwrote external proxy 127.0.0.1:17808 with %q", store3.strings["ProxyServer"])
	}

	// 4. DiscardWithoutOverwrite drops backup without modifying registry.
	store4 := newFakeProxyRegStore()
	pb4, err := enableSystemProxyWithStore(store4, "127.0.0.1:10808", bPath)
	if err != nil {
		t.Fatalf("enable #4: %v", err)
	}
	if err := pb4.DiscardWithoutOverwrite(); err != nil {
		t.Fatalf("DiscardWithoutOverwrite: %v", err)
	}
	if store4.strings["ProxyServer"] != "127.0.0.1:10808" {
		t.Fatalf("DiscardWithoutOverwrite modified registry")
	}
	if _, err := loadProxyBackup(bPath); err == nil {
		t.Fatalf("expected backup removed by DiscardWithoutOverwrite")
	}

	// 5. defaultProxyOverride covers full RFC1918 172.16..172.31 range.
	for n := 16; n <= 31; n++ {
		needle := "172." + string(rune('0'+n/10)) + string(rune('0'+n%10)) + ".*"
		if !containsToken(defaultProxyOverride, needle) {
			t.Errorf("defaultProxyOverride missing %q", needle)
		}
	}
}

func containsToken(haystack, token string) bool {
	start := 0
	for i := 0; i <= len(haystack); i++ {
		if i == len(haystack) || haystack[i] == ';' {
			if haystack[start:i] == token {
				return true
			}
			start = i + 1
		}
	}
	return false
}
