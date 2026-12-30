//go:build !windows

package anticheat

import "os/exec"

func listProcessNamesLower() (map[string]struct{}, error) {
	return map[string]struct{}{}, nil
}

func hideWindowCmd(cmd *exec.Cmd) {}

func detectConflictingServicesPlatform(candidates []string) []string {
	return nil
}
