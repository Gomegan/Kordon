package l3engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type memNetThrottleStore struct {
	hasVal   bool
	val      uint32
	bootTime time.Time
}

func (m *memNetThrottleStore) Read() (uint32, bool, error) {
	if !m.hasVal {
		return 0, false, nil
	}
	return m.val, true, nil
}

func (m *memNetThrottleStore) Write(v uint32) error {
	m.hasVal = true
	m.val = v
	return nil
}

func (m *memNetThrottleStore) Delete() error {
	m.hasVal = false
	m.val = 0
	return nil
}

func (m *memNetThrottleStore) BootTime() time.Time {
	return m.bootTime
}

func TestNetThrottleEnableRebootDisableAndRestore(t *testing.T) {
	tmpDir := t.TempDir()
	backupPath := filepath.Join(tmpDir, "kordon-netthrottle-backup.json")
	boot := time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC)
	now := boot.Add(2 * time.Hour)

	// 1. Enable from Windows default 10 -> saves backup, writes 0xFFFFFFFF, reboot_required=true.
	store := &memNetThrottleStore{hasVal: true, val: NetThrottleDefaultValue, bootTime: boot}
	st, err := setNetThrottle(store, backupPath, true, now)
	if err != nil {
		t.Fatalf("enable failed: %v", err)
	}
	if !st.Enabled || !st.Managed || !st.RebootRequired || st.CurrentValue != NetThrottleDisabledValue {
		t.Fatalf("unexpected enabled status: %+v", st)
	}
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected backup file created: %v", err)
	}

	// 2. After simulated reboot (bootTime > appliedAt) -> reboot_required=false.
	store.bootTime = now.Add(time.Minute)
	stAfterBoot := queryNetThrottleStatus(store, backupPath)
	if !stAfterBoot.Enabled || !stAfterBoot.Managed || stAfterBoot.RebootRequired {
		t.Fatalf("expected RebootRequired=false after reboot, got %+v", stAfterBoot)
	}

	// 3. Disable -> restores exact prev value 10 and deletes backup file.
	stOff, err := setNetThrottle(store, backupPath, false, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	if stOff.Enabled || stOff.Managed || !stOff.HasValue || stOff.CurrentValue != NetThrottleDefaultValue {
		t.Fatalf("expected restored value 10 & unmanaged, got %+v", stOff)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed on disable, err=%v", err)
	}

	// 4. Enable when value did not originally exist -> restore deletes the value cleanly.
	absentStore := &memNetThrottleStore{hasVal: false, bootTime: boot}
	if _, err := setNetThrottle(absentStore, backupPath, true, now); err != nil {
		t.Fatalf("enable on absent value failed: %v", err)
	}
	if err := restoreNetThrottleIfManaged(absentStore, backupPath); err != nil {
		t.Fatalf("restore on absent value failed: %v", err)
	}
	if absentStore.hasVal {
		t.Fatalf("expected value deleted on restore when originally absent, got %d", absentStore.val)
	}

	// 5. restoreNetThrottleIfManaged without backup leaves user's manual 0xFFFFFFFF untouched.
	manualStore := &memNetThrottleStore{hasVal: true, val: NetThrottleDisabledValue, bootTime: boot}
	if err := restoreNetThrottleIfManaged(manualStore, backupPath); err != nil {
		t.Fatalf("restore without backup failed: %v", err)
	}
	if !manualStore.hasVal || manualStore.val != NetThrottleDisabledValue {
		t.Fatalf("expected manual value preserved without backup, got has=%v val=%d", manualStore.hasVal, manualStore.val)
	}

	// 6. Explicit disable without backup resets manual 0xFFFFFFFF to Windows default 10.
	stManualOff, err := setNetThrottle(manualStore, backupPath, false, now)
	if err != nil {
		t.Fatalf("explicit disable without backup failed: %v", err)
	}
	if stManualOff.Enabled || stManualOff.CurrentValue != NetThrottleDefaultValue {
		t.Fatalf("expected explicit disable to reset to 10, got %+v", stManualOff)
	}
}
