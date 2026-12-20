package nodriver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func buildTestClientHello(sni string) []byte {
	// Build minimal valid TLS 1.2 ClientHello with SNI extension 0x0000
	var sniExt bytes.Buffer
	sniBytes := []byte(sni)
	listLen := 1 + 2 + len(sniBytes)
	extLen := 2 + listLen
	binary.Write(&sniExt, binary.BigEndian, uint16(0x0000))
	binary.Write(&sniExt, binary.BigEndian, uint16(extLen))
	binary.Write(&sniExt, binary.BigEndian, uint16(listLen))
	sniExt.WriteByte(0x00) // host_name
	binary.Write(&sniExt, binary.BigEndian, uint16(len(sniBytes)))
	sniExt.Write(sniBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})                 // TLS 1.2
	body.Write(make([]byte, 32))                   // Random
	body.WriteByte(0)                              // Session ID len
	binary.Write(&body, binary.BigEndian, uint16(2)) // Cipher suites len
	body.Write([]byte{0x13, 0x01})                 // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})                 // Compression: null
	binary.Write(&body, binary.BigEndian, uint16(sniExt.Len()))
	body.Write(sniExt.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	bLen := body.Len()
	hs.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestFindTLSSNISplitOffsetAndSplit(t *testing.T) {
	ch := buildTestClientHello("www.youtube.com")
	off := FindTLSSNISplitOffset(ch)
	if off <= 0 || off >= len(ch) {
		t.Fatalf("expected valid SNI split offset, got %d (len=%d)", off, len(ch))
	}
	sniIdx := bytes.Index(ch, []byte("www.youtube.com"))
	if off < sniIdx || off > sniIdx+len("www.youtube.com") {
		t.Fatalf("split offset %d outside SNI [%d..%d]", off, sniIdx, sniIdx+len("www.youtube.com"))
	}

	chunks := SplitTLSClientHello(ch)
	if len(chunks) != 3 {
		t.Fatalf("expected 3 TLS ClientHello chunks, got %d", len(chunks))
	}
	rejoined := bytes.Join(chunks, nil)
	if !bytes.Equal(rejoined, ch) {
		t.Fatalf("rejoined ClientHello chunks differ from original")
	}
}

func TestZeroDriverProxyConnectRelaysSplitClientHello(t *testing.T) {
	// Local echo target that verifies it receives the complete reassembled ClientHello
	targetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer targetLn.Close()

	wantCH := buildTestClientHello("discord.com")
	gotCh := make(chan []byte, 1)
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len(wantCH))
		_, _ = io.ReadFull(conn, buf)
		gotCh <- buf
		_, _ = conn.Write([]byte("HELLO_OK"))
	}()

	prx := NewProxy()
	addr, err := prx.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer prx.Stop()

	if !prx.Status().Running || prx.Status().ListenAddr == "" {
		t.Fatalf("expected proxy running status, got %+v", prx.Status())
	}

	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	_, _ = io.WriteString(conn, "CONNECT "+targetLn.Addr().String()+" HTTP/1.1\r\nHost: "+targetLn.Addr().String()+"\r\n\r\n")
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !bytes.Contains([]byte(line), []byte("200")) {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", line, err)
	}
	// Consume blank line
	_, _ = br.ReadString('\n')

	if _, err := conn.Write(wantCH); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}

	select {
	case got := <-gotCh:
		if !bytes.Equal(got, wantCH) {
			t.Fatalf("upstream received corrupted ClientHello")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for upstream ClientHello")
	}

	reply := make([]byte, 8)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "HELLO_OK" {
		t.Fatalf("unexpected relay reply: %q (err=%v)", string(reply), err)
	}

	// Verify real Go tls.Config ClientHello is also cleanly parsed (including Go 1.24 ML-KEM!)
	c1, c2 := net.Pipe()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "www.instagram.com", MinVersion: tls.VersionTLS12})
		_ = tc.HandshakeContext(context.Background())
		_ = c1.Close()
	}()
	realCH, _ := readInitialTLSRecord(c2, bufio.NewReader(c2))
	_ = c2.Close()
	if off := FindTLSSNISplitOffset(realCH); off <= 0 {
		t.Fatalf("FindTLSSNISplitOffset failed on real Go 1.24 ML-KEM ClientHello (len=%d)", len(realCH))
	}
}
