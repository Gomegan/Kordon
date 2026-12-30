//go:build !windows

package l3engine

import "context"

type DNSBackup struct{}

func EnableLocalDNS(backupPath string) (*DNSBackup, error) { return &DNSBackup{}, nil }

func EnableLocalDNSWithOptions(backupPath string, allowIPv6 bool) (*DNSBackup, error) {
	return &DNSBackup{}, nil
}

func (b *DNSBackup) Restore() error { return nil }

func (b *DNSBackup) RestoreFast(ctx context.Context) error { return nil }

func RestoreSavedDNS(backupPath string) error { return nil }

func RestoreSavedDNSIfPresent(backupPath string) bool { return false }

func RestoreSavedDNSIfPresentErr(backupPath string) (bool, error) { return false, nil }

func FlushWindowsDNS() {}
