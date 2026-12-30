//go:build !windows

package l3engine

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}

func configureWinwsProcess(cmd *exec.Cmd) {}

func elevateCurrentProcess() {}

func ensureTCPTimestamps() {}

func UnloadWinDivertDriver() error { return nil }
