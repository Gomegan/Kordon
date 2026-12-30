package tgbridge

import (
	"encoding/binary"
	"testing"
)

func FuzzMsgSplitter(f *testing.F) {
	// Abridged short packet (len byte = 2 => 8 bytes payload)
	f.Add(uint8(0), append([]byte{2}, make([]byte, 8)...))
	// Abridged extended 0x7f packet
	ext := []byte{0x7f, 0x04, 0x00, 0x00}
	ext = append(ext, make([]byte, 16)...)
	f.Add(uint8(0), ext)
	// Abridged oversized length (must disable cleanly without OOM/panic)
	f.Add(uint8(0), []byte{0x7f, 0xFF, 0xFF, 0xFF, 0x01, 0x02})
	// Intermediate valid packet
	inter := make([]byte, 12)
	binary.LittleEndian.PutUint32(inter[0:4], 8)
	f.Add(uint8(1), inter)
	// Intermediate oversized length
	f.Add(uint8(1), []byte{0xFF, 0xFF, 0xFF, 0x7F, 0x00})
	// Empty
	f.Add(uint8(2), []byte{})

	f.Fuzz(func(t *testing.T, protoSel uint8, data []byte) {
		var proto uint32
		switch protoSel % 3 {
		case 0:
			proto = protoTagAbridged
		case 1:
			proto = protoTagIntermediate
		default:
			proto = protoTagPadded
		}
		sp := newMsgSplitter(proto)
		// Feed in both one-shot and half-split chunks
		if len(data) > 1 {
			mid := len(data) / 2
			_ = sp.split(data[:mid], data[:mid])
			_ = sp.split(data[mid:], data[mid:])
		} else {
			_ = sp.split(data, data)
		}
		_ = sp.flush()
		if uint64(len(sp.cipherBuf)) > maxSplitBufBytes || uint64(len(sp.plainBuf)) > maxSplitBufBytes {
			t.Fatalf("msgSplitter exceeded maxSplitBufBytes: cipher=%d plain=%d", len(sp.cipherBuf), len(sp.plainBuf))
		}
	})
}
