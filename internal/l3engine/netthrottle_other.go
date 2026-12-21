//go:build !windows

package l3engine

import "errors"

func GetNetThrottleStatus(backupPath string) NetThrottleStatus {
	return NetThrottleStatus{Supported: false}
}

func SetNetThrottleDisabled(backupPath string, disableThrottle bool) (NetThrottleStatus, error) {
	return NetThrottleStatus{Supported: false}, errors.New("NetworkThrottlingIndex is Windows-only")
}

func RestoreNetThrottleIfManaged(backupPath string) error {
	return nil
}
