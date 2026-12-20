//go:build windows

package nodriver

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37

	defaultProxyOverride = "localhost;127.*;10.*;172.16.*;192.168.*;*.ru;*.su;*.xn--p1ai;vk.com;*.vk.com;*.userapi.com;*.yandex.net;*.yastatic.net;gosuslugi.ru;*.gosuslugi.ru;steampowered.com;*.steampowered.com;steamcontent.com;*.steamcontent.com;epicgames.com;*.epicgames.com;riotgames.com;*.riotgames.com;riotgames.net;*.riotgames.net;playvalorant.com;*.playvalorant.com;faceit.com;*.faceit.com;github.com;*.github.com;githubusercontent.com;*.githubusercontent.com;<local>"
)

var (
	modWininet             = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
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

// Restore reverts Windows WinINET proxy settings back to their pre-Kordon state and deletes backupPath.
func (b *ProxyBackup) Restore() {
	if b == nil {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err == nil {
		defer k.Close()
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
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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
