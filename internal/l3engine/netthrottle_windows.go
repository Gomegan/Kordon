//go:build windows

package l3engine

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	multimediaProfileKeyPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile`
	networkThrottlingValue   = `NetworkThrottlingIndex`
)

var (
	modKernel32NT      = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64 = modKernel32NT.NewProc("GetTickCount64")

	netThrottleCacheMu   sync.Mutex
	netThrottleCachePath string
	netThrottleCacheSet  bool
	netThrottleCached    NetThrottleStatus
)

type winNetThrottleStore struct{}

func (winNetThrottleStore) Read() (uint32, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, multimediaProfileKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	defer k.Close()

	val, valType, err := k.GetIntegerValue(networkThrottlingValue)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	if valType != registry.DWORD {
		return 0, false, fmt.Errorf("unexpected registry type %d for %s", valType, networkThrottlingValue)
	}
	return uint32(val), true, nil
}

func (winNetThrottleStore) Write(val uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, multimediaProfileKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Multimedia\\SystemProfile: %w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue(networkThrottlingValue, val); err != nil {
		return fmt.Errorf("set %s: %w", networkThrottlingValue, err)
	}
	return nil
}

func (winNetThrottleStore) Delete() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, multimediaProfileKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open Multimedia\\SystemProfile: %w", err)
	}
	defer k.Close()
	if err := k.DeleteValue(networkThrottlingValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete %s: %w", networkThrottlingValue, err)
	}
	return nil
}

func (winNetThrottleStore) BootTime() time.Time {
	r1, _, _ := procGetTickCount64.Call()
	uptime := time.Duration(uint64(r1)) * time.Millisecond
	return time.Now().Add(-uptime)
}

// GetNetThrottleStatus returns the cached live status of Windows NetworkThrottlingIndex
// so frequent UI /api/status polling performs zero repeated registry or disk I/O.
// Transient read errors are not cached permanently.
func GetNetThrottleStatus(backupPath string) NetThrottleStatus {
	netThrottleCacheMu.Lock()
	defer netThrottleCacheMu.Unlock()
	if netThrottleCacheSet && netThrottleCachePath == backupPath {
		return netThrottleCached
	}
	store := winNetThrottleStore{}
	_, _, readErr := store.Read()
	st := queryNetThrottleStatus(store, backupPath)
	if readErr == nil {
		netThrottleCachePath = backupPath
		netThrottleCached = st
		netThrottleCacheSet = true
	}
	return st
}

// SetNetThrottleDisabled toggles Windows NetworkThrottlingIndex (0xFFFFFFFF vs saved backup/default 10).
func SetNetThrottleDisabled(backupPath string, disableThrottle bool) (NetThrottleStatus, error) {
	netThrottleCacheMu.Lock()
	st, err := setNetThrottle(winNetThrottleStore{}, backupPath, disableThrottle, time.Now())
	if err == nil {
		netThrottleCachePath = backupPath
		netThrottleCached = st
		netThrottleCacheSet = true
	} else {
		netThrottleCacheSet = false
	}
	netThrottleCacheMu.Unlock()
	if err == nil {
		if disableThrottle {
			log.Printf("[system] NetworkThrottlingIndex отключён (0xFFFFFFFF, бэкап сохранён) — вступит в силу после перезагрузки ПК")
		} else if st.HasValue {
			log.Printf("[system] NetworkThrottlingIndex возвращён к исходному значению Windows (%d)", st.CurrentValue)
		} else {
			log.Printf("[system] NetworkThrottlingIndex удалён (значение по умолчанию Windows: 10)")
		}
	}
	return st, err
}

// RestoreNetThrottleIfManaged reverts NetworkThrottlingIndex ONLY if Kordon created a backup file.
func RestoreNetThrottleIfManaged(backupPath string) error {
	netThrottleCacheMu.Lock()
	defer netThrottleCacheMu.Unlock()
	err := restoreNetThrottleIfManaged(winNetThrottleStore{}, backupPath)
	netThrottleCacheSet = false
	return err
}
