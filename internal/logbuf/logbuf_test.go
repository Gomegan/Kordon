package logbuf

import "testing"

func TestRingBufferTrimsOldestLines(t *testing.T) {
	r := New(3)
	_, _ = r.Write([]byte("line1\nline2\n"))
	_, _ = r.Write([]byte("line3\nline4\r\n"))
	got := r.Lines()
	if len(got) != 3 || got[0] != "line2" || got[1] != "line3" || got[2] != "line4" {
		t.Fatalf("unexpected ring buffer lines: %v", got)
	}
}
