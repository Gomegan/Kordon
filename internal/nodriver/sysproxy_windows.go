//go:build windows

package nodriver

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"kordon/internal/winsys"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
	maxProxyBackupBytes           = 64 << 10

	defaultProxyOverride = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.ru;*.su;*.xn--p1ai;vk.com;*.vk.com;*.userapi.com;*.yandex.net;*.yastatic.net;gosuslugi.ru;*.gosuslugi.ru;steampowered.com;*.steampowered.com;steamcontent.com;*.steamcontent.com;epicgames.com;*.epicgames.com;riotgames.com;*.riotgames.com;riotgames.net;*.riotgames.net;playvalorant.com;*.playvalorant.com;faceit.com;*.faceit.com;github.com;*.github.com;githubusercontent.com;*.githubusercontent.com;<local>"
)

var (
	modWininet             = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = modWininet.NewProc("InternetSetOptionW")
)

type proxyRegStore interface {
	GetDWord(name string) (uint32, bool, error)
	GetString(name string) (string, bool, error)
	SetDWord(name string, val uint32) error
	SetString(name string, val string) error
	Delete(name string) error
	Notify()
	Close()
}

type winProxyRegStore struct {
	k registry.Key
}

func openWinProxyRegStore(access uint32) (proxyRegStore, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, access)
	if err != nil {
		return nil, err
	}
	return &winProxyRegStore{k: k}, nil
}

func (s *winProxyRegStore) GetDWord(name string) (uint32, bool, error) {
	v, _, err := s.k.GetIntegerValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return uint32(v), true, nil
}

func (s *winProxyRegStore) GetString(name string) (string, bool, error) {
	v, _, err := s.k.GetStringValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	return v, true, nil
}

func (s *winProxyRegStore) SetDWord(name string, val uint32) error { return s.k.SetDWordValue(name, val) }
func (s *winProxyRegStore) SetString(name, val string) error      { return s.k.SetStringValue(name, val) }
func (s *winProxyRegStore) Delete(name string) error {
	err := s.k.DeleteValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}
func (s *winProxyRegStore) Notify() { notifyWinInetProxyChanged() }
func (s *winProxyRegStore) Close()  { _ = s.k.Close() }

// ProxyBackup records the user's pre-Kordon Windows WinINET system proxy settings on disk
// so even an abrupt PC power loss during an anti-cheat pause can cleanly restore original settings.
type ProxyBackup struct {
	PrevEnable   uint32 `json:"prev_enable"`
	HasEnable    bool   `json:"has_enable"`
	PrevServer   string `json:"prev_server"`
	HasServer    bool   `json:"has_server"`
	PrevOverride string `json:"prev_override"`
	HasOverride  bool   `json:"has_override"`
	AppliedAddr  string `json:"applied_addr,omitempty"`
	backupPath   string
}

// EnableSystemProxy points Windows WinINET user proxy to proxyAddr (e.g. "127.0.0.1:10808")
// after durably persisting the original registry settings to backupPath, and notifies browsers immediately.
// Fails closed without touching the registry if backup saving fails.
func EnableSystemProxy(proxyAddr, backupPath string) (*ProxyBackup, error) {
	store, err := openWinProxyRegStore(registry.QUERY_VALUE | registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("open Internet Settings registry key: %w", err)
	}
	defer store.Close()
	return enableSystemProxyWithStore(store, proxyAddr, backupPath)
}

func enableSystemProxyWithStore(store proxyRegStore, proxyAddr, backupPath string) (*ProxyBackup, error) {
	var backup *ProxyBackup
	createdNew := false
	if backupPath != "" {
		if existing, loadErr := loadProxyBackup(backupPath); loadErr == nil {
			backup = existing
		}
	}
	if backup == nil {
		b := &ProxyBackup{backupPath: backupPath, AppliedAddr: proxyAddr}
		if v, ok, err := store.GetDWord("ProxyEnable"); err == nil && ok {
			b.PrevEnable = v
			b.HasEnable = true
		}
		if v, ok, err := store.GetString("ProxyServer"); err == nil && ok {
			b.PrevServer = v
			b.HasServer = true
		}
		if v, ok, err := store.GetString("ProxyOverride"); err == nil && ok {
			b.PrevOverride = v
			b.HasOverride = true
		}
		backup = b
		createdNew = true
	} else {
		backup.AppliedAddr = proxyAddr
	}
	if backupPath != "" {
		if err := saveProxyBackup(backupPath, backup); err != nil {
			return nil, fmt.Errorf("persist proxy backup before switching WinINET: %w", err)
		}
	}

	rollbackPartial := func() {
		if backup.HasServer {
			_ = store.SetString("ProxyServer", backup.PrevServer)
		} else {
			_ = store.Delete("ProxyServer")
		}
		if backup.HasOverride {
			_ = store.SetString("ProxyOverride", backup.PrevOverride)
		} else {
			_ = store.Delete("ProxyOverride")
		}
		if backup.HasEnable {
			_ = store.SetDWord("ProxyEnable", backup.PrevEnable)
		} else {
			_ = store.SetDWord("ProxyEnable", 0)
		}
		store.Notify()
		if createdNew && backupPath != "" {
			_ = os.Remove(backupPath)
		}
	}

	if err := store.SetString("ProxyServer", proxyAddr); err != nil {
		rollbackPartial()
		return nil, fmt.Errorf("set ProxyServer: %w", err)
	}
	if err := store.SetString("ProxyOverride", defaultProxyOverride); err != nil {
		rollbackPartial()
		return nil, fmt.Errorf("set ProxyOverride: %w", err)
	}
	if err := store.SetDWord("ProxyEnable", 1); err != nil {
		rollbackPartial()
		return nil, fmt.Errorf("set ProxyEnable: %w", err)
	}
	store.Notify()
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

// DiscardWithoutOverwrite removes the persisted backup file WITHOUT modifying Windows WinINET
// (used when another coordinated app such as Ambi VPN took over sysproxy).
func (b *ProxyBackup) DiscardWithoutOverwrite() error {
	if b == nil || b.backupPath == "" {
		return nil
	}
	if err := os.Remove(b.backupPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Restore reverts Windows WinINET proxy settings back to their pre-Kordon state and deletes backupPath
// ONLY when restoration succeeds cleanly.
func (b *ProxyBackup) Restore() error {
	return b.RestoreWithOpts(false)
}

// RestoreWithOpts is like Restore, but when fastShutdown is true skips isDeadLoopbackProxyServer
// TCP probes so Windows shutdown never clobbers a legitimate user loopback proxy or burns 5s timeout.
func (b *ProxyBackup) RestoreWithOpts(fastShutdown bool) error {
	if b == nil {
		return nil
	}
	store, err := openWinProxyRegStore(registry.QUERY_VALUE | registry.SET_VALUE)
	if err != nil {
		log.Printf("[nodriver] предупреждение: не удалось открыть реестр WinINET для восстановления (%v) — бэкап СОХРАНЁН", err)
		return err
	}
	defer store.Close()
	return b.restoreWithStore(store, fastShutdown)
}

func (b *ProxyBackup) restoreWithStore(store proxyRegStore, fastShutdown bool) error {
	// Never clobber another app's live proxy (e.g. Ambi sysproxy) if ProxyServer was changed externally.
	if b.AppliedAddr != "" {
		curSrv, hasCurSrv, gerr := store.GetString("ProxyServer")
		if gerr == nil && hasCurSrv {
			cs := strings.TrimSpace(curSrv)
			if cs != "" && !strings.EqualFold(cs, strings.TrimSpace(b.AppliedAddr)) {
				log.Printf("[nodriver] текущий WinINET ProxyServer (%s) уже изменён другой программой (ожидался %s) — не перезаписываем", cs, b.AppliedAddr)
				if b.backupPath != "" {
					if rerr := os.Remove(b.backupPath); rerr != nil && !os.IsNotExist(rerr) {
						return rerr
					}
				}
				return nil
			}
		}
	}

	var errs []error
	if !fastShutdown && b.HasEnable && b.PrevEnable == 1 && b.HasServer && isDeadLoopbackProxyServer(b.PrevServer) {
		log.Printf("[nodriver] прежний локальный прокси %s уже не отвечает — отключаем WinINET-прокси вместо восстановления мёртвого порта", b.PrevServer)
		if err := store.SetDWord("ProxyEnable", 0); err != nil {
			errs = append(errs, fmt.Errorf("set ProxyEnable=0: %w", err))
		}
		if err := store.Delete("ProxyServer"); err != nil {
			errs = append(errs, fmt.Errorf("delete ProxyServer: %w", err))
		}
	} else {
		if b.HasEnable {
			if err := store.SetDWord("ProxyEnable", b.PrevEnable); err != nil {
				errs = append(errs, fmt.Errorf("restore ProxyEnable: %w", err))
			}
		} else {
			if err := store.SetDWord("ProxyEnable", 0); err != nil {
				errs = append(errs, fmt.Errorf("reset ProxyEnable: %w", err))
			}
		}
		if b.HasServer {
			if err := store.SetString("ProxyServer", b.PrevServer); err != nil {
				errs = append(errs, fmt.Errorf("restore ProxyServer: %w", err))
			}
		} else {
			if err := store.Delete("ProxyServer"); err != nil {
				errs = append(errs, fmt.Errorf("delete ProxyServer: %w", err))
			}
		}
	}
	if b.HasOverride {
		if err := store.SetString("ProxyOverride", b.PrevOverride); err != nil {
			errs = append(errs, fmt.Errorf("restore ProxyOverride: %w", err))
		}
	} else {
		if err := store.Delete("ProxyOverride"); err != nil {
			errs = append(errs, fmt.Errorf("delete ProxyOverride: %w", err))
		}
	}
	store.Notify()

	if len(errs) > 0 {
		joined := errors.Join(errs...)
		log.Printf("[nodriver] предупреждение: восстановление WinINET-прокси завершилось с ошибкой (бэкап СОХРАНЁН): %v", joined)
		return joined
	}
	if b.backupPath != "" {
		if rerr := os.Remove(b.backupPath); rerr != nil && !os.IsNotExist(rerr) {
			log.Printf("[nodriver] предупреждение: прокси восстановлен, но не удалось удалить бэкап %q: %v", b.backupPath, rerr)
		}
	}
	log.Printf("[nodriver] системный прокси Windows полностью восстановлен.")
	return nil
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
	return b.Restore()
}

// DiscardSavedProxy removes a stale backup file without overwriting active WinINET settings.
func DiscardSavedProxy(backupPath string) error {
	if backupPath == "" {
		return nil
	}
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func notifyWinInetProxyChanged() {
	if procInternetSetOptionW.Find() == nil {
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
		_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
	}
}

func saveProxyBackup(path string, b *ProxyBackup) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return winsys.AtomicWriteDurable(path, raw, 0o600)
}

func loadProxyBackup(path string) (*ProxyBackup, error) {
	raw, err := winsys.ReadFileBoundedNoReparse(path, maxProxyBackupBytes)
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
