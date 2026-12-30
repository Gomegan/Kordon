package gamefilter

import (
	"encoding/binary"
	"testing"
)

func buildValidIPv4UDPPacket(srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], []byte{192, 0, 2, 1})
	copy(pkt[16:20], []byte{198, 51, 100, 10})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	return pkt
}

func FuzzParseIPv4UDP(f *testing.F) {
	f.Add(buildValidIPv4UDPPacket(54321, 19305, []byte("hello")))
	frag := buildValidIPv4UDPPacket(54321, 19305, []byte("frag"))
	frag[6] = 0x20 // MF bit set
	f.Add(frag)
	f.Add([]byte{})
	f.Add([]byte{0x45, 0x00, 0x00, 0x10})
	badLen := buildValidIPv4UDPPacket(1000, 2000, []byte("abc"))
	binary.BigEndian.PutUint16(badLen[24:26], 0xFFFF)
	f.Add(badLen)

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _, _, _, ok := ParseIPv4UDP(data)
		if !ok {
			return
		}
		if len(data) < 28 {
			t.Fatalf("ParseIPv4UDP accepted short packet len=%d", len(data))
		}
		ihl := int(data[0]&0x0F) * 4
		if ihl < 20 || ihl+8 > len(data) {
			t.Fatalf("ParseIPv4UDP returned ok with invalid ihl=%d len=%d", ihl, len(data))
		}
		cp := append([]byte(nil), data...)
		_ = RewriteUDPSrcPort(cp, 55000)
		_ = RewriteUDPDstPort(cp, 19300)
	})
}
