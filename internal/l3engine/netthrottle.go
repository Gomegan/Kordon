package l3engine

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"kordon/internal/winsys"
)

const (
	// NetThrottleDefaultValue is Windows' default Multimedia\SystemProfile\NetworkThrottlingIndex (10 packets/ms).
	NetThrottleDefaultValue uint32 = 10
	// NetThrottleDisabledValue disables Windows multimedia network throttling (0xFFFFFFFF).
	NetThrottleDisabledValue uint32 = 0xFFFFFFFF
	maxNetThrottleBackupBytes int64 = 64 << 10
)

// NetThrottleBackup persists the user's pre-Kordon NetworkThrottlingIndex value for safe rollback.
type NetThrottleBackup struct {
	HasPrev   bool      `json:"has_prev"`
	PrevValue uint32    `json:"prev_value"`
	AppliedAt time.Time `json:"applied_at"`
}

// NetThrottleStatus reports live NetworkThrottlingIndex state for Web UI and diagnostics.
type NetThrottleStatus struct {
	Supported      bool   `json:"supported"`
	Enabled        bool   `json:"enabled"`
	RebootRequired bool   `json:"reboot_required"`
	Managed        bool   `json:"managed"`
	CurrentValue   uint32 `json:"current_value"`
	HasValue       bool   `json:"has_value"`
}

type netThrottleStore interface {
	Read() (val uint32, exists bool, err error)
	Write(val uint32) error
	Delete() error
	BootTime() time.Time
}

func loadNetThrottleBackup(path string) (*NetThrottleBackup, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	raw, err := winsys.ReadFileBoundedNoReparse(path, maxNetThrottleBackupBytes)
	if err != nil {
		return nil, err
	}
	var b NetThrottleBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func saveNetThrottleBackup(path string, b NetThrottleBackup) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return winsys.AtomicWriteDurable(path, data, 0o600)
}

func queryNetThrottleStatus(store netThrottleStore, backupPath string) NetThrottleStatus {
	st := NetThrottleStatus{Supported: true}
	val, hasVal, err := store.Read()
	if err != nil {
		return st
	}
	st.CurrentValue = val
	st.HasValue = hasVal
	st.Enabled = hasVal && val == NetThrottleDisabledValue

	if b, berr := loadNetThrottleBackup(backupPath); berr == nil && b != nil {
		st.Managed = true
		if st.Enabled && !b.AppliedAt.IsZero() && b.AppliedAt.After(store.BootTime().Add(5*time.Second)) {
			st.RebootRequired = true
		}
	}
	return st
}

func setNetThrottle(store netThrottleStore, backupPath string, disableThrottle bool, now time.Time) (NetThrottleStatus, error) {
	if disableThrottle {
		curVal, hasCur, err := store.Read()
		if err != nil {
			return queryNetThrottleStatus(store, backupPath), err
		}
		alreadyDisabled := hasCur && curVal == NetThrottleDisabledValue
		var backup NetThrottleBackup
		hadExisting := false
		if existing, berr := loadNetThrottleBackup(backupPath); berr == nil && existing != nil {
			hadExisting = true
			backup = *existing
			if !alreadyDisabled {
				backup.AppliedAt = now
			}
		} else {
			backup = NetThrottleBackup{
				HasPrev:   hasCur,
				PrevValue: curVal,
				AppliedAt: now,
			}
		}
		if err := saveNetThrottleBackup(backupPath, backup); err != nil {
			return queryNetThrottleStatus(store, backupPath), err
		}
		if err := store.Write(NetThrottleDisabledValue); err != nil {
			if !hadExisting && backupPath != "" {
				_ = os.Remove(backupPath)
			}
			return queryNetThrottleStatus(store, backupPath), err
		}
		return queryNetThrottleStatus(store, backupPath), nil
	}

	if b, berr := loadNetThrottleBackup(backupPath); berr == nil && b != nil {
		if b.HasPrev {
			if err := store.Write(b.PrevValue); err != nil {
				return queryNetThrottleStatus(store, backupPath), err
			}
		} else {
			if err := store.Delete(); err != nil {
				return queryNetThrottleStatus(store, backupPath), err
			}
		}
		if rerr := os.Remove(backupPath); rerr != nil && !os.IsNotExist(rerr) {
			return queryNetThrottleStatus(store, backupPath), fmt.Errorf("remove netthrottle backup: %w", rerr)
		}
		return queryNetThrottleStatus(store, backupPath), nil
	}

	// No Kordon backup (user previously modified it manually): restore Windows default 10 cleanly.
	if err := store.Write(NetThrottleDefaultValue); err != nil {
		return queryNetThrottleStatus(store, backupPath), err
	}
	return queryNetThrottleStatus(store, backupPath), nil
}

func restoreNetThrottleIfManaged(store netThrottleStore, backupPath string) error {
	b, err := loadNetThrottleBackup(backupPath)
	if err != nil || b == nil {
		return nil
	}
	if b.HasPrev {
		if werr := store.Write(b.PrevValue); werr != nil {
			return werr
		}
	} else {
		if derr := store.Delete(); derr != nil {
			return derr
		}
	}
	if rerr := os.Remove(backupPath); rerr != nil && !os.IsNotExist(rerr) {
		return fmt.Errorf("remove netthrottle backup: %w", rerr)
	}
	return nil
}
