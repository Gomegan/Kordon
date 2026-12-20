//go:build !windows

package desktop

type Manager struct {
	Title      string
	URL        string
	DataPath   string
	OnFallback func()
}

func (m *Manager) Show() {
	if m != nil && m.OnFallback != nil {
		go m.OnFallback()
	}
}

func (m *Manager) Close() {}
