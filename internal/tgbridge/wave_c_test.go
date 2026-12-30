package tgbridge

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestWaveCTGBridgeValidationAndHardening(t *testing.T) {
	// 1. NormalizeWorkerHost rejects IP literals and local domains
	for _, bad := range []string{"127.0.0.1", "169.254.169.254", "localhost", "my.local", "https://10.0.0.5/apiws"} {
		if got := NormalizeWorkerHost(bad); got != "" {
			t.Errorf("NormalizeWorkerHost(%q) = %q, want empty", bad, got)
		}
	}
	if got := NormalizeWorkerHost("https://my-tg.workers.dev/path"); got != "my-tg.workers.dev" {
		t.Errorf("NormalizeWorkerHost valid worker = %q", got)
	}

	// 2. msgSplitter enforces 4 MiB cap & shrinks oversized buffers
	sp := newMsgSplitter(protoTagIntermediate)
	bigHdr := make([]byte, 4)
	binary.LittleEndian.PutUint32(bigHdr, 10<<20) // 10 MiB > 4 MiB cap
	parts := sp.split(bigHdr, bigHdr)
	if len(parts) != 1 || !sp.disabled {
		t.Errorf("expected oversized MTProto frame to disable splitter and pass through")
	}

	// 3. wsConn rejects control frame with FIN=0 and non-zero RSV bits, and reassembles fragments
	makeClient := func(raw []byte) *wsConn {
		c1, c2 := net.Pipe()
		go func() {
			_, _ = c2.Write(raw)
			_ = c2.Close()
		}()
		return &wsConn{conn: c1, br: bufio.NewReader(c1)}
	}
	wsBadFin := makeClient([]byte{0x09, 0x00}) // Ping with FIN=0
	if _, err := wsBadFin.RecvBinary(); err == nil {
		t.Errorf("expected wsConn to reject Ping with FIN=0")
	}
	_ = wsBadFin.Close()

	wsBadRSV := makeClient([]byte{0xC2, 0x00}) // RSV1=1 binary
	if _, err := wsBadRSV.RecvBinary(); err == nil {
		t.Errorf("expected wsConn to reject non-zero RSV bits")
	}
	_ = wsBadRSV.Close()

	// Fragmented binary message: "hel" + "lo"
	frag := []byte{
		0x02, 0x03, 'h', 'e', 'l',
		0x80, 0x02, 'l', 'o',
	}
	wsFrag := makeClient(frag)
	msg, err := wsFrag.RecvBinary()
	_ = wsFrag.Close()
	if err != nil || !bytes.Equal(msg, []byte("hello")) {
		t.Errorf("expected fragmented reassembly 'hello', got %q err=%v", msg, err)
	}

	// 4. maybeRotateSlowSlot resets consecErrs on rotation
	h := newH2MediaClient(nil)
	s0 := h.slots[0]
	s1 := h.slots[1]
	s0.ewmaMs.Store(900)
	s0.consecErrs.Store(5)
	s1.ewmaMs.Store(100)
	h.maybeRotateSlowSlot(0, s0)
	if s0.consecErrs.Load() != 0 {
		t.Errorf("expected maybeRotateSlowSlot to reset consecErrs to 0, got %d", s0.consecErrs.Load())
	}
}
