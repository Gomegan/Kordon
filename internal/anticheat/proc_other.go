//go:build !windows

package anticheat

import "os/exec"

func listProcessNamesLower() map[string]struct{} {
	return map[string]struct{}{}
}

func hideWindowCmd(cmd *exec.Cmd) {}

func detectConflictingServicesPlatform(candidates []string) []string {
	return nil
}
