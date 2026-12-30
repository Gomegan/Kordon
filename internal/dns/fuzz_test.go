package dns

import (
	"encoding/binary"
	"testing"
)

func buildFuzzDNSQuery(name string, qtype, qclass uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], 0x1234)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			lbl := name[start:i]
			if len(lbl) > 0 && len(lbl) <= 63 {
				msg = append(msg, byte(len(lbl)))
				msg = append(msg, lbl...)
			}
			start = i + 1
		}
	}
	msg = append(msg, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], qclass)
	msg = append(msg, tail[:]...)
	return msg
}

func FuzzParseQuestion(f *testing.F) {
	f.Add(buildFuzzDNSQuery("example.com", 1, 1))
	f.Add(buildFuzzDNSQuery("www.youtube.com", 65, 1))
	// Compression pointer loop
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		qname, _, ok := parseQuestion(data)
		if ok && len(qname) > 255 {
			t.Fatalf("parseQuestion returned oversized name len=%d", len(qname))
		}
	})
}

func FuzzSanitizeHTTPSResponse(f *testing.F) {
	// Minimal HTTPS response with compression pointer & RRSIG
	pkt := []byte{
		0xAB, 0xCD, 0x81, 0x80,
		0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x41, 0x00, 0x01,
		0xC0, 0x0C, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C,
		0x00, 0x0B,
		0x00, 0x01, 0x00,
		0x00, 0x01, 0x00, 0x03, 0x02, 'h', '3',
	}
	f.Add(pkt, true, true)
	f.Add(pkt, true, false)
	f.Add(pkt, false, true)
	// Compression loop in answer owner
	f.Add([]byte{0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C}, true, true)
	f.Add([]byte{}, true, true)

	f.Fuzz(func(t *testing.T, data []byte, stripECH, stripH3 bool) {
		out, changed := SanitizeHTTPSResponse(data, stripECH, stripH3)
		if !changed && len(out) != len(data) {
			t.Fatalf("unchanged output length mismatch: got %d want %d", len(out), len(data))
		}
		if changed && len(out) > len(data)*8+4096 {
			t.Fatalf("sanitized output blew up: in=%d out=%d", len(data), len(out))
		}
	})
}
