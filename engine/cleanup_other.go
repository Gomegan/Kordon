//go:build !windows

package engine

func cleanupOrphanedWinws(destDir string) bool { return false }
