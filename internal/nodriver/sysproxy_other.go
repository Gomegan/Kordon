//go:build !windows

package nodriver

// ProxyBackup is a no-op stub on non-Windows platforms.
type ProxyBackup struct{}

func EnableSystemProxy(proxyAddr, backupPath string) (*ProxyBackup, error) {
	return &ProxyBackup{}, nil
}

func (b *ProxyBackup) Restore() error { return nil }

func (b *ProxyBackup) RestoreWithOpts(fastShutdown bool) error { return nil }

func (b *ProxyBackup) DiscardWithoutOverwrite() error { return nil }

func RestoreSavedProxy(backupPath string) error { return nil }

func DiscardSavedProxy(backupPath string) error { return nil }
