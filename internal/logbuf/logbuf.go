package logbuf

import (
	"strings"
	"sync"
	"unicode/utf8"
)

const maxLineBytes = 4096

func truncateLineUTF8(line string, limit int) string {
	if len(line) <= limit {
		return line
	}
	const ellipsis = "..."
	if limit <= len(ellipsis) {
		cut := limit
		for cut > 0 && !utf8.RuneStart(line[cut]) {
			cut--
		}
		return line[:cut]
	}
	// Reserve room for "..." and walk back to a valid UTF-8 rune boundary.
	cut := limit - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(line[cut]) {
		cut--
	}
	return line[:cut] + ellipsis
}

// Ring captures the last N log lines in memory for live display in the Web UI
// (especially useful when Kordon runs silently in the Windows system tray without a console).
type Ring struct {
	mu    sync.RWMutex
	lines []string
	max   int
}

// New creates a log ring buffer retaining up to maxLines entries.
func New(maxLines int) *Ring {
	if maxLines <= 0 {
		maxLines = 150
	}
	return &Ring{
		lines: make([]string, 0, maxLines),
		max:   maxLines,
	}
}

func (r *Ring) Write(p []byte) (int, error) {
	text := strings.ReplaceAll(string(p), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	parts := strings.Split(strings.TrimRight(text, "\n"), "\n")

	r.mu.Lock()
	for _, line := range parts {
		if line == "" {
			continue
		}
		line = truncateLineUTF8(line, maxLineBytes)
		if len(r.lines) >= r.max {
			copy(r.lines, r.lines[1:])
			r.lines[len(r.lines)-1] = line
		} else {
			r.lines = append(r.lines, line)
		}
	}
	r.mu.Unlock()
	return len(p), nil
}

// Lines returns a copy of all buffered log lines (oldest to newest).
func (r *Ring) Lines() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}
