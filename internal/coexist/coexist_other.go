//go:build !windows

package coexist

import (
	"os"

	"kordon/internal/winsys"
)

func isReparsePoint(path string) bool {
	if err := winsys.CheckNoReparseComponents(path); err != nil {
		return true
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink != 0
}

func atomicWriteFile(path string, data []byte) error {
	return winsys.AtomicWriteDurable(path, data, 0o600)
}

func readFileBoundedNoReparse(path string, maxBytes int64) ([]byte, error) {
	return winsys.ReadFileBoundedNoReparse(path, maxBytes)
}

func verifyAmbiProcess(pid uint32, updatedAt int64) bool {
	return false
}
