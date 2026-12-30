package tcpboost

import (
	"encoding/binary"
	"strings"
	"testing"
)

func buildFuzzClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	extData := make([]byte, 2+1+2+len(sniBytes))
	binary.BigEndian.PutUint16(extData[0:2], uint16(1+2+len(sniBytes)))
	extData[2] = 0 // host_name
	binary.BigEndian.PutUint16(extData[3:5], uint16(len(sniBytes)))
	copy(extData[5:], sniBytes)

	exts := make([]byte, 4+len(extData))
	binary.BigEndian.PutUint16(exts[0:2], 0) // server_name
	binary.BigEndian.PutUint16(exts[2:4], uint16(len(extData)))
	copy(exts[4:], extData)

	body := make([]byte, 2+32+1+2+2+1+1+2+len(exts))
	body[0], body[1] = 0x03, 0x03
	p := 2 + 32
	body[p] = 0 // session_id len
	p++
	binary.BigEndian.PutUint16(body[p:p+2], 2)
	p += 2
	body[p], body[p+1] = 0x13, 0x01
	p += 2
	body[p] = 1 // compression len
	p++
	body[p] = 0 // null compression
	p++
	binary.BigEndian.PutUint16(body[p:p+2], uint16(len(exts)))
	p += 2
	copy(body[p:], exts)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func FuzzExtractTLSSNI(f *testing.F) {
	f.Add(buildFuzzClientHello("example.com"))
	f.Add(buildFuzzClientHello("discord-attachments-uploads-prd.storage.googleapis.com"))
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		sni, ok := ExtractTLSSNI(data)
		if ok && (sni == "" || strings.ContainsAny(sni, "\r\n")) {
			t.Fatalf("ExtractTLSSNI returned invalid SNI %q", sni)
		}
	})
}
