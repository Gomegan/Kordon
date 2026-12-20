//go:build !windows

package autostart

import "errors"

func IsEnabled() bool             { return false }
func Enable(exePath string) error { return errors.New("autostart via Task Scheduler is Windows-only") }
func SyncPath(exePath string)     {}
func Disable() error              { return nil }
