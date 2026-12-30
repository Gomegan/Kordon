package nodriver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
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
	prx.allowPrivate = true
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

func makeSelfSignedTLSConfig(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
}

func TestSplitTLSRecordBreaksSNIAndHandshakesRealTLS13(t *testing.T) {
	ch := buildTestClientHello("www.youtube.com")
	recs, ok := SplitTLSRecord(ch)
	if !ok || len(recs) != 2 {
		t.Fatalf("expected 2 fragmented TLS records, got ok=%v len=%d", ok, len(recs))
	}
	// Neither fragmented record may contain the full unbroken SNI hostname!
	if bytes.Contains(recs[0], []byte("www.youtube.com")) || bytes.Contains(recs[1], []byte("www.youtube.com")) {
		t.Fatalf("SNI hostname was not split across the two TLS records")
	}
	// Reassembling the record payloads must equal the exact original handshake payload
	rePayload := append(append([]byte(nil), recs[0][5:]...), recs[1][5:]...)
	if !bytes.Equal(rePayload, ch[5:]) {
		t.Fatalf("reassembled TLS record payloads differ from original")
	}

	// Real TLS 1.3 server verifying both Mode 0 (TLS Record Split) and transparent Mode 0 -> Mode 1 (Winsock MSG_OOB) escalation!
	const fakeHost = "blocked-test.example.org"
	tlsCfg := makeSelfSignedTLSConfig(t, fakeHost)
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tls target: %v", err)
	}
	defer rawLn.Close()

	var attempts atomic.Int32
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			n := attempts.Add(1)
			go func(conn net.Conn, attempt int32) {
				defer conn.Close()
				// Simulate stateful TSPU dropping Attempt #1 (Mode 0: TLS Record Split) immediately on ClientHello!
				if attempt == 1 {
					buf := make([]byte, 512)
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Read(buf)
					return // immediate TCP close/FIN -> triggers auto-escalation to Mode 1 (Winsock MSG_OOB)!
				}
				// Attempt #2+ (Mode 1: Winsock MSG_OOB!) completes a REAL TLS 1.3 handshake!
				tc := tls.Server(conn, tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = tc.Write([]byte("TLS13_OOB_OK"))
			}(c, n)
		}
	}()

	prx := NewProxy()
	prx.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", rawLn.Addr().String())
	}
	pAddr, err := prx.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer prx.Stop()

	dialViaProxy := func() string {
		conn, err := net.DialTimeout("tcp4", pAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "CONNECT "+fakeHost+":443 HTTP/1.1\r\nHost: "+fakeHost+":443\r\n\r\n")
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !bytes.Contains([]byte(line), []byte("200")) {
			t.Fatalf("CONNECT failed: %q err=%v", line, err)
		}
		_, _ = br.ReadString('\n')

		tc := tls.Client(conn, &tls.Config{
			ServerName:         fakeHost,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS 1.3 handshake via nodriver proxy failed: %v", err)
		}
		reply := make([]byte, 12)
		if _, err := io.ReadFull(tc, reply); err != nil {
			t.Fatalf("read TLS reply: %v", err)
		}
		return string(reply)
	}

	// First request: Attempt #1 drops -> transparently escalates to Mode 1 (Winsock MSG_OOB) -> succeeds!
	if got := dialViaProxy(); got != "TLS13_OOB_OK" {
		t.Fatalf("unexpected first TLS reply: %q", got)
	}
	if gotMode := prx.getHostMode(fakeHost); gotMode != modeOOBSplit {
		t.Fatalf("expected cached host mode %v, got %v", modeOOBSplit, gotMode)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 upstream attempts (drop + auto-escalated OOB), got %d", attempts.Load())
	}

	// Second request: uses cached Mode 1 immediately (only +1 upstream attempt!)
	if got := dialViaProxy(); got != "TLS13_OOB_OK" {
		t.Fatalf("unexpected second TLS reply: %q", got)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected cached OOB mode to succeed on 1 attempt (total 3), got %d", attempts.Load())
	}

	// Verify Mode 0 (TLS Record Split) ALSO completes a real TLS 1.3 handshake cleanly on first try!
	prx.setHostMode(fakeHost, modeTLSRecSplit)
	if got := dialViaProxy(); got != "TLS13_OOB_OK" {
		t.Fatalf("unexpected Mode 0 (TLS record split) TLS reply: %q", got)
	}
	if prx.getHostMode(fakeHost) != modeTLSRecSplit || attempts.Load() != 4 {
		t.Fatalf("expected Mode 0 to succeed on 1 attempt (mode=%v attempts=%d)", prx.getHostMode(fakeHost), attempts.Load())
	}
}

func TestNoDriverTLSAlertEscalatesIPCIDRExcludeAndFastStop(t *testing.T) {
	// 1. Public IP and CIDR exclusions must be honored by isExcludedHost
	prx := NewProxy()
	addr, err := prx.Start("127.0.0.1:0", []string{"1.2.3.4", "198.51.100.0/24", "2001:db8::/32"})
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	if !prx.isExcludedHost("1.2.3.4") || !prx.isExcludedHost("198.51.100.42") || !prx.isExcludedHost("2001:db8::1") {
		t.Fatalf("expected explicit IP and IPv4/IPv6 CIDR exclusions to match")
	}
	if prx.isExcludedHost("8.8.8.8") {
		t.Fatalf("non-excluded public IP must not match")
	}

	// 2. Stop() must unblock immediately even with an idle connected client
	idleClient, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial idle client: %v", err)
	}
	defer idleClient.Close()
	stopStart := time.Now()
	prx.Stop()
	if elapsed := time.Since(stopStart); elapsed > 1*time.Second {
		t.Fatalf("expected Stop() to abort idle client immediately, took %v", elapsed)
	}

	// 3. TLS Alert (0x15) on Attempt #1 MUST escalate to next mode instead of caching the broken mode
	const fakeHost = "alert-test.example.org"
	tlsCfg := makeSelfSignedTLSConfig(t, fakeHost)
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer rawLn.Close()

	var attempts atomic.Int32
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			n := attempts.Add(1)
			go func(conn net.Conn, attempt int32) {
				defer conn.Close()
				if attempt == 1 {
					buf := make([]byte, 512)
					_, _ = conn.Read(buf)
					// Send a TLS fatal alert record (ContentType=0x15, TLS 1.2, len=2, fatal, handshake_failure)
					_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28})
					return
				}
				tc := tls.Server(conn, tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				_, _ = tc.Write([]byte("ALERT_ESC_OK"))
			}(c, n)
		}
	}()

	prx2 := NewProxy()
	prx2.dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp4", rawLn.Addr().String())
	}
	pAddr, err := prx2.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("start prx2: %v", err)
	}
	defer prx2.Stop()

	conn, err := net.DialTimeout("tcp4", pAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial prx2: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+fakeHost+":443 HTTP/1.1\r\nHost: "+fakeHost+":443\r\n\r\n")
	br := bufio.NewReader(conn)
	_, _ = br.ReadString('\n')
	_, _ = br.ReadString('\n')
	tc := tls.Client(conn, &tls.Config{ServerName: fakeHost, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("expected TLS alert escalation to succeed: %v", err)
	}
	out := make([]byte, 12)
	if _, err := io.ReadFull(tc, out); err != nil || string(out) != "ALERT_ESC_OK" {
		t.Fatalf("unexpected reply after alert escalation: %q err=%v", string(out), err)
	}
	if prx2.getHostMode(fakeHost) != modeOOBSplit {
		t.Fatalf("expected escalated host mode %v, got %v", modeOOBSplit, prx2.getHostMode(fakeHost))
	}
}

func TestProxyStopUnblocksHangingPlainHTTP(t *testing.T) {
	upLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hanging upstream: %v", err)
	}
	defer upLn.Close()

	reqReceived := make(chan struct{}, 1)
	stopUp := make(chan struct{})
	defer close(stopUp)
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		if n, _ := c.Read(buf); n > 0 {
			reqReceived <- struct{}{}
		}
		// Hold connection open silently until test ends so io.Copy(client, up) stays blocked.
		<-stopUp
	}()

	prx := NewProxy()
	prx.allowPrivate = true
	pAddr, err := prx.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}

	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		conn, err := net.DialTimeout("tcp4", pAddr, 2*time.Second)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "GET http://"+upLn.Addr().String()+"/hang HTTP/1.1\r\nHost: "+upLn.Addr().String()+"\r\nConnection: close\r\n\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}()

	select {
	case <-reqReceived:
	case <-time.After(3 * time.Second):
		prx.Stop()
		t.Fatalf("hanging upstream did not receive proxied HTTP request")
	}

	stopStart := time.Now()
	stopped := make(chan struct{})
	go func() {
		prx.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
			t.Fatalf("Proxy.Stop() took too long on hanging plain HTTP: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Proxy.Stop() hung on plain HTTP upstream blocked in io.Copy")
	}
	<-reqDone
}
