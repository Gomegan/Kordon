//go:build !windows

package nodriver

// ProxyBackup is a no-op stub on non-Windows platforms.
type ProxyBackup struct{}

func EnableSystemProxy(proxyAddr, backupPath string) (*ProxyBackup, error) {
	return &ProxyBackup{}, nil
}

func (b *ProxyBackup) Restore() {}

func RestoreSavedProxy(backupPath string) error { return nil }
