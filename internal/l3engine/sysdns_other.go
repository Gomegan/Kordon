//go:build !windows

package l3engine

type DNSBackup struct{}

func EnableLocalDNS(backupPath string) (*DNSBackup, error) { return &DNSBackup{}, nil }

func EnableLocalDNSWithOptions(backupPath string, allowIPv6 bool) (*DNSBackup, error) {
	return &DNSBackup{}, nil
}

func (b *DNSBackup) Restore() {}

func RestoreSavedDNS(backupPath string) error { return nil }

func RestoreSavedDNSIfPresent(backupPath string) bool { return false }

func FlushWindowsDNS() {}
