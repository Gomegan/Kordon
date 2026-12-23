//go:build !windows

package gamefilter

import "fmt"

type Engine struct{}

func NewEngine() *Engine { return &Engine{} }

func (e *Engine) Start(engineDir string) error { return nil }

func (e *Engine) StartWithOptions(engineDir string, opts Options) error { return nil }

func (e *Engine) Stop() {}

func (e *Engine) Stats() Stats { return Stats{} }

func (e *Engine) ReprobeECMP() (int, int64) { return 0, 0 }

func (e *Engine) SetDSCPQoS(enabled bool) {}

func (e *Engine) SetExcludedServerIPs(ips []string) {}

func CompileFilter(dllPath, filter string) error {
	return fmt.Errorf("WinDivert is Windows-only")
}

func CalcChecksumsWithDLL(dllPath string, pkt []byte) error {
	return fmt.Errorf("WinDivert is Windows-only")
}
