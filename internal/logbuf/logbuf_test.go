package logbuf

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRingBufferTrimsOldestLines(t *testing.T) {
	r := New(3)
	_, _ = r.Write([]byte("line1\nline2\n"))
	_, _ = r.Write([]byte("line3\nline4\r\n"))
	got := r.Lines()
	if len(got) != 3 || got[0] != "line2" || got[1] != "line3" || got[2] != "line4" {
		t.Fatalf("unexpected ring buffer lines: %v", got)
	}
}

func TestRingBufferTruncatesLongUTF8LineCleanly(t *testing.T) {
	r := New(5)
	long := strings.Repeat("я", 3000) + "\r\nnext\n"
	_, _ = r.Write([]byte(long))
	got := r.Lines()
	if len(got) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(got))
	}
	if len(got[0]) > 4096 {
		t.Fatalf("expected line truncated to <=4096 bytes, got %d", len(got[0]))
	}
	if !utf8.ValidString(got[0]) {
		t.Fatalf("truncated line produced invalid UTF-8")
	}
	if got[1] != "next" {
		t.Fatalf("expected second line 'next', got %q", got[1])
	}
}
