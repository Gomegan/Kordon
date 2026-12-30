package tgproxy

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestBuildFakeTLSClientHelloSpec(t *testing.T) {
	key, _ := hex.DecodeString("0123456789abcdef0123456789abcdef")
	hello, clientRandom, err := buildFakeTLSClientHello(key, "www.google.com")
	if err != nil {
		t.Fatalf("buildFakeTLSClientHello failed: %v", err)
	}
	if len(hello) != 517 {
		t.Fatalf("expected 517-byte Fake-TLS ClientHello, got %d", len(hello))
	}
	if hello[0] != 0x16 || hello[1] != 0x03 || hello[2] != 0x01 {
		t.Fatalf("invalid TLS record header: %x", hello[:5])
	}
	recLen := int(binary.BigEndian.Uint16(hello[3:5]))
	if recLen != len(hello)-5 {
		t.Fatalf("record length mismatch: header=%d actual=%d", recLen, len(hello)-5)
	}
	if !bytes.Contains(hello, []byte("www.google.com")) {
		t.Fatalf("SNI domain not present in ClientHello")
	}
	if len(clientRandom) != 32 {
		t.Fatalf("expected 32-byte clientRandom, got %d", len(clientRandom))
	}

	// Verify first 28 bytes of clientRandom match pure HMAC-SHA256(key, zeroedHello)
	zeroed := append([]byte(nil), hello...)
	for i := 0; i < 32; i++ {
		zeroed[11+i] = 0
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(zeroed)
	digest := mac.Sum(nil)
	if !hmac.Equal(clientRandom[:28], digest[:28]) {
		t.Fatalf("HMAC-SHA256 prefix mismatch in ClientHello random")
	}
}

func mockFakeTLSServer(t *testing.T, key []byte, mode string) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

		// 1. Read Fake-TLS ClientHello record header & body
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		chBody := make([]byte, recLen)
		if _, err := io.ReadFull(conn, chBody); err != nil {
			return
		}
		clientRandom := append([]byte(nil), chBody[6:38]...)

		// 2. Build 3-record Fake-TLS ServerHello response signed with HMAC-SHA256
		shBody := make([]byte, 44)
		shBody[0] = 0x02 // ServerHello
		shBody[3] = 38   // handshake length
		shBody[4] = 0x03
		shBody[5] = 0x03
		// [6:38] zeroed server random placeholder

		var full bytes.Buffer
		var shHdr [5]byte
		shHdr[0] = 0x16
		shHdr[1] = 0x03
		shHdr[2] = 0x03
		binary.BigEndian.PutUint16(shHdr[3:5], uint16(len(shBody)))
		full.Write(shHdr[:])
		full.Write(shBody)
		full.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}) // CCS
		full.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8})

		raw := full.Bytes()
		mac := hmac.New(sha256.New, key)
		mac.Write(clientRandom)
		mac.Write(raw)
		copy(raw[11:43], mac.Sum(nil))
		if _, err := conn.Write(raw); err != nil {
			return
		}

		if mode == "drop_after_tls" {
			return
		}

		// 3. Read client CCS + ApplicationData via fakeTLSConn
		tlsConn := &fakeTLSConn{conn: conn}
		var wireInit [64]byte
		if _, err := io.ReadFull(tlsConn, wireInit[:]); err != nil {
			return
		}

		// Server decrypts client stream using client's encKey/encIV
		cHash := sha256.New()
		cHash.Write(wireInit[8:40])
		cHash.Write(key)
		cBlock, _ := aes.NewCipher(cHash.Sum(nil))
		cStream := cipher.NewCTR(cBlock, wireInit[40:56])

		var plainInit [64]byte
		cStream.XORKeyStream(plainInit[:], wireInit[:])
		if !bytes.Equal(plainInit[56:60], []byte{0xdd, 0xdd, 0xdd, 0xdd}) {
			t.Errorf("expected padded intermediate tag 0xdddddddd, got %x", plainInit[56:60])
			return
		}
		gotDC := int16(binary.LittleEndian.Uint16(plainInit[60:62]))
		if gotDC != 2 {
			t.Errorf("expected dcID=2, got %d", gotDC)
			return
		}

		// Server encrypts response stream using reversed bytes [8:56]
		var rev [48]byte
		for i := 0; i < 48; i++ {
			rev[i] = wireInit[55-i]
		}
		sHash := sha256.New()
		sHash.Write(rev[0:32])
		sHash.Write(key)
		sBlock, _ := aes.NewCipher(sHash.Sum(nil))
		sStream := cipher.NewCTR(sBlock, rev[32:48])

		decReader := cipher.StreamReader{S: cStream, R: tlsConn}

		for round := 0; round < 2; round++ {
			var lenBuf [4]byte
			if _, err := io.ReadFull(decReader, lenBuf[:]); err != nil {
				return
			}
			fLen := binary.LittleEndian.Uint32(lenBuf[:])
			reqFrame := make([]byte, fLen)
			if _, err := io.ReadFull(decReader, reqFrame); err != nil {
				return
			}
			if binary.LittleEndian.Uint32(reqFrame[20:24]) != 0xbe7e8ef1 {
				t.Errorf("round %d: expected req_pq_multi 0xbe7e8ef1, got 0x%08x", round, binary.LittleEndian.Uint32(reqFrame[20:24]))
				return
			}
			reqNonce := reqFrame[24:40]

			if mode == "err_404" {
				var errResp [8]byte
				binary.LittleEndian.PutUint32(errResp[0:4], 4)
				neg := int32(-404)
				binary.LittleEndian.PutUint32(errResp[4:8], uint32(neg))
				enc := make([]byte, len(errResp))
				sStream.XORKeyStream(enc, errResp[:])
				_, _ = tlsConn.Write(enc)
				return
			}

			// Build valid resPQ frame with 7 trailing Padded Intermediate padding bytes
			const msgDataLen = 64
			const padLen = 7
			const frameLen = 20 + msgDataLen + padLen
			resp := make([]byte, 4+frameLen)
			binary.LittleEndian.PutUint32(resp[0:4], frameLen)
			// [4:12] auth_key_id = 0
			binary.LittleEndian.PutUint64(resp[12:20], uint64(time.Now().Unix())<<32)
			binary.LittleEndian.PutUint32(resp[20:24], msgDataLen)
			binary.LittleEndian.PutUint32(resp[24:28], 0x05162463) // resPQ#05162463
			copy(resp[28:44], reqNonce)
			if mode == "bad_nonce" {
				resp[28] ^= 0xff
			}
			// Add server_nonce / pq dummy bytes + trailing padding
			copy(resp[44:60], bytes.Repeat([]byte{0x42}, 16))
			copy(resp[4+20+msgDataLen:], bytes.Repeat([]byte{0xaa}, padLen))

			enc := make([]byte, len(resp))
			sStream.XORKeyStream(enc, resp)
			if _, err := tlsConn.Write(enc); err != nil {
				return
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, func() { _ = ln.Close() }
}

func TestProbeMTProtoDCWithMockFakeTLSProxy(t *testing.T) {
	keyHex := "0123456789abcdef0123456789abcdef"
	key, _ := hex.DecodeString(keyHex)
	secret := "ee" + keyHex + hex.EncodeToString([]byte("www.google.com"))

	// Happy path: Fake-TLS HMAC + Obfuscated2 + 2x req_pq_multi/resPQ with Padded Intermediate padding
	host, port, cleanup := mockFakeTLSServer(t, key, "ok")
	defer cleanup()
	hsMs, dcMs, remoteIP, err := probeMTProtoDCWithOpts(context.Background(), host, port, secret, 2, true)
	if err != nil {
		t.Fatalf("expected happy path success, got error: %v", err)
	}
	if dcMs < 1 || remoteIP != "127.0.0.1" {
		t.Fatalf("unexpected probe results: hs=%dms dc=%dms ip=%q", hsMs, dcMs, remoteIP)
	}

	// Failure modes
	for _, tc := range []struct {
		mode string
		desc string
	}{
		{"drop_after_tls", "proxy drops immediately after Fake-TLS handshake (dead backend)"},
		{"err_404", "DC returns 4-byte MTProto -404 transport error"},
		{"bad_nonce", "resPQ returns mismatched nonce"},
	} {
		h, p, cl := mockFakeTLSServer(t, key, tc.mode)
		_, _, _, err := probeMTProtoDCWithOpts(context.Background(), h, p, secret, 2, true)
		cl()
		if err == nil {
			t.Errorf("mode %s (%s): expected error, got nil", tc.mode, tc.desc)
		}
	}
}

func TestLiveFindProxiesSmoke(t *testing.T) {
	if os.Getenv("KORDON_LIVE_TEST") != "1" {
		t.Skip("set KORDON_LIVE_TEST=1 to run live MTProxy DC2+DC4 verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	list, err := FindLiveProxies(ctx, 5)
	if err != nil {
		t.Fatalf("FindLiveProxies error: %v", err)
	}
	if len(list) == 0 {
		t.Fatalf("no live DC-verified MTProto proxies returned")
	}
	for _, p := range list {
		t.Logf("VERIFIED MTProxy: %s:%d (sni=%s) ping=%dms hs=%dms dc2=%dms dc4=%dms dc_verified=%v",
			p.Host, p.Port, p.Domain, p.PingMs, p.HandshakeMs, p.DC2Ms, p.DC4Ms, p.DCVerified)
	}
}
