//go:build !windows

package desktop

import "time"

type Manager struct {
	Title      string
	URL        string
	AuthToken  string
	DataPath   string
	OnFallback func()
}

func (m *Manager) Show() {
	if m != nil && m.OnFallback != nil {
		go m.OnFallback()
	}
}

func (m *Manager) Close() {}

func (m *Manager) CloseAndWait(time.Duration) {}

func RunWindowProcess(title, rawURL, dataPath string, parentPID int) int { return 1 }
