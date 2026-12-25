//go:build windows

package nodriver

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	proxyMoveFileReplaceExisting = 0x1
	proxyMoveFileWriteThrough    = 0x8

	defaultProxyOverride = "localhost;127.*;10.*;172.16.*;192.168.*;*.ru;*.su;*.xn--p1ai;vk.com;*.vk.com;*.userapi.com;*.yandex.net;*.yastatic.net;gosuslugi.ru;*.gosuslugi.ru;steampowered.com;*.steampowered.com;steamcontent.com;*.steamcontent.com;epicgames.com;*.epicgames.com;riotgames.com;*.riotgames.com;riotgames.net;*.riotgames.net;playvalorant.com;*.playvalorant.com;faceit.com;*.faceit.com;github.com;*.github.com;githubusercontent.com;*.githubusercontent.com;<local>"
)

var (
	modWininet             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
	modKernel32Proxy       = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExWProxy   = modKernel32Proxy.NewProc("MoveFileExW")
)

// ProxyBackup records the user's pre-Kordon Windows WinINET system proxy settings on disk
// so even an abrupt PC power loss during an anti-cheat pause can cleanly restore original settings.
type ProxyBackup struct {
	PrevEnable   uint32 `json:"prev_enable"`
	HasEnable    bool   `json:"has_enable"`
	PrevServer   string `json:"prev_server"`
	HasServer    bool   `json:"has_server"`
	PrevOverride string `json:"prev_override"`
	HasOverride  bool   `json:"has_override"`
	backupPath   string
}

// EnableSystemProxy points Windows WinINET user proxy to proxyAddr (e.g. "127.0.0.1:10808")
// after persisting the original registry settings to backupPath, and notifies browsers immediately.
func EnableSystemProxy(proxyAddr, backupPath string) (*ProxyBackup, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer k.Close()

	var backup *ProxyBackup
	if backupPath != "" {
		if existing, loadErr := loadProxyBackup(backupPath); loadErr == nil {
			backup = existing
		}
	}
	if backup == nil {
		b := &ProxyBackup{backupPath: backupPath}
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
			b.PrevEnable = uint32(v)
			b.HasEnable = true
		}
		if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
			b.PrevServer = v
			b.HasServer = true
		}
		if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
			b.PrevOverride = v
			b.HasOverride = true
		}
		backup = b
		if backupPath != "" {
			_ = saveProxyBackup(backupPath, backup)
		}
	}

	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return nil, fmt.Errorf("set ProxyServer: %w", err)
	}
	if err := k.SetStringValue("ProxyOverride", defaultProxyOverride); err != nil {
		return nil, fmt.Errorf("set ProxyOverride: %w", err)
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return nil, fmt.Errorf("set ProxyEnable: %w", err)
	}
	notifyWinInetProxyChanged()
	log.Printf("[nodriver] системный прокси Windows переключён на %s (бэкап сохранён на диск)", proxyAddr)
	return backup, nil
}

// isDeadLoopbackProxyServer returns true when proxyServer points exclusively to loopback
// host:port endpoint(s) and none of them accept TCP connections within 150ms.
// Non-loopback (e.g. corporate) proxies always return false.
func isDeadLoopbackProxyServer(proxyServer string) bool {
	raw := strings.TrimSpace(proxyServer)
	if raw == "" {
		return false
	}
	var endpoints []string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			part = strings.TrimSpace(part[eq+1:])
		}
		if part != "" {
			endpoints = append(endpoints, part)
		}
	}
	if len(endpoints) == 0 {
		return false
	}
	sawLoopback := false
	for _, ep := range endpoints {
		host, port, err := net.SplitHostPort(ep)
		if err != nil || port == "" {
			return false
		}
		hl := strings.ToLower(strings.TrimSpace(host))
		isLoop := hl == "localhost"
		if !isLoop {
			if ip := net.ParseIP(hl); ip != nil && ip.IsLoopback() {
				isLoop = true
			}
		}
		if !isLoop {
			return false
		}
		sawLoopback = true
		conn, derr := net.DialTimeout("tcp", net.JoinHostPort(hl, port), 150*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return false
		}
	}
	return sawLoopback
}

// Restore reverts Windows WinINET proxy settings back to their pre-Kordon state and deletes backupPath.
func (b *ProxyBackup) Restore() {
	if b == nil {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err == nil {
		defer k.Close()
		if b.HasEnable && b.PrevEnable == 1 && b.HasServer && isDeadLoopbackProxyServer(b.PrevServer) {
			log.Printf("[nodriver] прежний локальный прокси %s уже не отвечает — отключаем WinINET-прокси вместо восстановления мёртвого порта", b.PrevServer)
			_ = k.SetDWordValue("ProxyEnable", 0)
			_ = k.DeleteValue("ProxyServer")
		} else {
			if b.HasEnable {
				_ = k.SetDWordValue("ProxyEnable", b.PrevEnable)
			} else {
				_ = k.SetDWordValue("ProxyEnable", 0)
			}
			if b.HasServer {
				_ = k.SetStringValue("ProxyServer", b.PrevServer)
			} else {
				_ = k.DeleteValue("ProxyServer")
			}
		}
		if b.HasOverride {
			_ = k.SetStringValue("ProxyOverride", b.PrevOverride)
		} else {
			_ = k.DeleteValue("ProxyOverride")
		}
		notifyWinInetProxyChanged()
	}
	if b.backupPath != "" {
		_ = os.Remove(b.backupPath)
	}
	log.Printf("[nodriver] системный прокси Windows полностью восстановлен.")
}

// RestoreSavedProxy checks if a crash-recovery proxy backup file exists on disk and restores it.
func RestoreSavedProxy(backupPath string) error {
	if backupPath == "" {
		return nil
	}
	b, err := loadProxyBackup(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	b.Restore()
	return nil
}

func notifyWinInetProxyChanged() {
	if procInternetSetOptionW.Find() == nil {
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
	}
}

func saveProxyBackup(path string, b *ProxyBackup) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, "kordon-proxy-backup-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if procMoveFileExWProxy.Find() == nil {
		srcPtr, errSrc := syscall.UTF16PtrFromString(tmp)
		dstPtr, errDst := syscall.UTF16PtrFromString(path)
		if errSrc == nil && errDst == nil {
			if r1, _, callErr := procMoveFileExWProxy.Call(
				uintptr(unsafe.Pointer(srcPtr)),
				uintptr(unsafe.Pointer(dstPtr)),
				proxyMoveFileReplaceExisting|proxyMoveFileWriteThrough,
			); r1 != 0 {
				cleanup = false
				return nil
			} else {
				return callErr
			}
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func loadProxyBackup(path string) (*ProxyBackup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b ProxyBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	b.backupPath = path
	return &b, nil
}
