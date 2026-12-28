package tcpboost

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

func buildTestClientHello(sni string, extraExtBytes int) []byte {
	var ext bytes.Buffer
	if sni != "" {
		name := []byte(sni)
		// extension type 0x0000 (server_name)
		binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		binary.Write(&ext, binary.BigEndian, uint16(len(name)+5))
		binary.Write(&ext, binary.BigEndian, uint16(len(name)+3))
		ext.WriteByte(0x00) // host_name
		binary.Write(&ext, binary.BigEndian, uint16(len(name)))
		ext.Write(name)
	}
	if extraExtBytes > 0 {
		// padding extension 0x0015
		binary.Write(&ext, binary.BigEndian, uint16(0x0015))
		binary.Write(&ext, binary.BigEndian, uint16(extraExtBytes))
		ext.Write(make([]byte, extraExtBytes))
	}

	var hsBody bytes.Buffer
	hsBody.Write([]byte{0x03, 0x03}) // legacy version TLS 1.2
	hsBody.Write(make([]byte, 32))   // random
	hsBody.WriteByte(0x00)           // session_id len
	hsBody.Write([]byte{0x00, 0x02, 0x13, 0x01})
	hsBody.Write([]byte{0x01, 0x00}) // compression methods
	binary.Write(&hsBody, binary.BigEndian, uint16(ext.Len()))
	hsBody.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	l := hsBody.Len()
	hs.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	hs.Write(hsBody.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestExtractTLSSNI(t *testing.T) {
	const host = "discord-attachments-uploads-prd.storage.googleapis.com"
	ch := buildTestClientHello(host, 0)
	got, ok := ExtractTLSSNI(ch)
	if !ok || got != host {
		t.Fatalf("standard ClientHello: got (%q, %v), want (%q, true)", got, ok, host)
	}

	// Post-quantum X25519MLKEM768 ClientHello (~2KB record)
	pq := buildTestClientHello(host, 2048)
	gotPQ, okPQ := ExtractTLSSNI(pq)
	if !okPQ || gotPQ != host {
		t.Fatalf("2KB PQ ClientHello: got (%q, %v), want (%q, true)", gotPQ, okPQ, host)
	}

	// Truncated / non-TLS / missing SNI must fail cleanly
	if _, ok := ExtractTLSSNI([]byte("GET / HTTP/1.1\r\n\r\n")); ok {
		t.Fatalf("HTTP payload must not parse as TLS ClientHello")
	}
	if _, ok := ExtractTLSSNI(ch[:20]); ok {
		t.Fatalf("truncated record must not parse")
	}
	if _, ok := ExtractTLSSNI(buildTestClientHello("", 0)); ok {
		t.Fatalf("ClientHello without SNI must return ok=false")
	}
}

func TestRelayRejectsLoopbackAndPrivateResolvedIPs(t *testing.T) {
	raw := []string{
		"127.10.44.3",
		"127.0.0.1",
		"192.168.0.1",
		"10.0.0.1",
		"172.16.1.1",
		"0.0.0.0",
		"169.254.1.1",
		"100.64.0.1",
		"198.18.0.1",
		"64.233.162.207",
		"64.233.162.207",
		"209.85.233.207",
	}
	got := filterPublicIPv4(raw)
	if len(got) != 2 || got[0] != "64.233.162.207" || got[1] != "209.85.233.207" {
		t.Fatalf("filterPublicIPv4(%v) = %v, want [64.233.162.207 209.85.233.207]", raw, got)
	}
}

func TestRelayRejectsNonAllowlistedSNI(t *testing.T) {
	var dials atomic.Int32
	r := New(nil)
	r.resolveHook = func(ctx context.Context, host string) ([]string, error) {
		dials.Add(1)
		return []string{"198.51.100.1"}, nil
	}
	addr, err := r.Start("127.0.0.1:0", DefaultHosts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Stop()

	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildTestClientHello("evil.example.com", 0)); err != nil {
		t.Fatalf("Write ClientHello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := conn.Read(b[:]); err == nil {
		t.Fatalf("expected relay to close connection for disallowed SNI")
	}
	if dials.Load() != 0 {
		t.Fatalf("expected 0 upstream resolves/dials for disallowed SNI, got %d", dials.Load())
	}
}

func startEchoServer(t *testing.T, serverHello []byte, onConn func(net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				if onConn != nil {
					onConn(conn)
					return
				}
				var hdr [5]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
				if _, err := io.CopyN(io.Discard, conn, int64(recLen)); err != nil {
					return
				}
				if _, err := conn.Write(serverHello); err != nil {
					return
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestRelayRacesAndPicksFastestUpstream(t *testing.T) {
	const host = "discord-attachments-uploads-prd.storage.googleapis.com"
	fakeServerHello := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0xAA}

	slowAddr, stopSlow := startEchoServer(t, fakeServerHello, nil)
	defer stopSlow()
	fastAddr, stopFast := startEchoServer(t, fakeServerHello, nil)
	defer stopFast()

	r := New(nil)
	r.raceCandidates = 6
	r.resolveHook = func(ctx context.Context, h string) ([]string, error) {
		return []string{"198.51.100.1", "198.51.100.2"}, nil
	}
	r.dialHook = func(ctx context.Context, ip, port string) (net.Conn, error) {
		target := fastAddr
		if ip == "198.51.100.1" {
			target = slowAddr
			timer := time.NewTimer(180 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		} else {
			time.Sleep(5 * time.Millisecond)
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", target)
	}

	relayAddr, err := r.Start("127.0.0.1:0", DefaultHosts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Stop()

	conn, err := net.DialTimeout("tcp4", relayAddr, time.Second)
	if err != nil {
		t.Fatalf("Dial relay: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(buildTestClientHello(host, 64)); err != nil {
		t.Fatalf("Write ClientHello: %v", err)
	}
	gotSH := make([]byte, len(fakeServerHello))
	if _, err := io.ReadFull(conn, gotSH); err != nil {
		t.Fatalf("Read ServerHello: %v", err)
	}
	if !bytes.Equal(gotSH, fakeServerHello) {
		t.Fatalf("ServerHello mismatch: got %x want %x", gotSH, fakeServerHello)
	}

	payload := make([]byte, 300*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	go func() {
		_, _ = conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	echoed, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll echoed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed payload mismatch: got %dB want %dB", len(echoed), len(payload))
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r.Status().ActiveConns == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := r.Status()
	if st.LastWinnerIP != "198.51.100.2" {
		t.Fatalf("expected fast IP 198.51.100.2 to win, got %q", st.LastWinnerIP)
	}
	if st.TotalConns != 1 || st.Failovers != 0 || st.ActiveConns != 0 {
		t.Fatalf("unexpected relay stats: %+v", st)
	}
	if st.BytesUp < int64(len(payload)) || st.BytesDown < int64(len(payload)) {
		t.Fatalf("unexpected byte counts: up=%d down=%d", st.BytesUp, st.BytesDown)
	}
}

func TestRelayFailoversToBackupWhenPrimaryResetsHandshake(t *testing.T) {
	const host = "discord-attachments-uploads-prd.storage.googleapis.com"
	fakeServerHello := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0xBB}

	// Primary accepts immediately and closes right after reading ClientHello (simulates RST/blackhole).
	badAddr, stopBad := startEchoServer(t, nil, func(conn net.Conn) {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err == nil {
			recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
			_, _ = io.CopyN(io.Discard, conn, int64(recLen))
		}
		_ = conn.Close()
	})
	defer stopBad()
	goodAddr, stopGood := startEchoServer(t, fakeServerHello, nil)
	defer stopGood()

	r := New(nil)
	r.raceCandidates = 2
	r.resolveHook = func(ctx context.Context, h string) ([]string, error) {
		return []string{"198.51.100.10", "198.51.100.20"}, nil
	}
	r.dialHook = func(ctx context.Context, ip, port string) (net.Conn, error) {
		if ip == "198.51.100.20" {
			time.Sleep(25 * time.Millisecond)
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", goodAddr)
		}
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", badAddr)
	}

	relayAddr, err := r.Start("127.0.0.1:0", DefaultHosts)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Stop()

	conn, err := net.DialTimeout("tcp4", relayAddr, time.Second)
	if err != nil {
		t.Fatalf("Dial relay: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write(buildTestClientHello(host, 0)); err != nil {
		t.Fatalf("Write ClientHello: %v", err)
	}
	gotSH := make([]byte, len(fakeServerHello))
	if _, err := io.ReadFull(conn, gotSH); err != nil {
		t.Fatalf("Read failover ServerHello: %v", err)
	}
	if !bytes.Equal(gotSH, fakeServerHello) {
		t.Fatalf("failover ServerHello mismatch: got %x want %x", gotSH, fakeServerHello)
	}
	msg := []byte("hello-after-failover")
	go func() {
		_, _ = conn.Write(msg)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	echoed, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(echoed, msg) {
		t.Fatalf("echo after failover failed: got %q err=%v", echoed, err)
	}
	st := r.Status()
	if st.Failovers != 1 || st.LastWinnerIP != "198.51.100.20" {
		t.Fatalf("expected 1 failover to 198.51.100.20, got %+v", st)
	}
}

func TestLiveDiscordUploadSpeedBeforeAfter(t *testing.T) {
	if os.Getenv("KORDON_LIVE_TCPBOOST_BENCH") != "1" {
		t.Skip("set KORDON_LIVE_TCPBOOST_BENCH=1 to run live Discord GCS upload benchmark")
	}
	const host = "discord-attachments-uploads-prd.storage.googleapis.com"
	payload := make([]byte, 1024*1024)
	_, _ = rand.Read(payload)

	resolver := dns.NewResolver()
	ifIdx, alias := netif.DetectPhysicalInterface()
	resolver.SetBoundIfIndex(ifIdx)
	t.Logf("Physical NIC: %s (ifIdx=%d)", alias, ifIdx)

	relay := New(resolver)
	relay.SetBoundIfIndex(ifIdx)
	relayAddr, err := relay.Start("127.10.44.3:0", DefaultHosts)
	if err != nil {
		t.Fatalf("relay.Start: %v", err)
	}
	defer relay.Stop()
	t.Logf("Temporary TCPBoost relay listening on %s", relayAddr)

	runPut := func(label, dialAddr string) {
		tr := &http.Transport{
			DisableKeepAlives: true,
			ForceAttemptHTTP2: false,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 8 * time.Second}
				if dialAddr != "" {
					return d.DialContext(ctx, "tcp4", dialAddr)
				}
				d.Control = netif.ControlBindPublicDial(ifIdx)
				return d.DialContext(ctx, "tcp4", addr)
			},
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Timeout: 15 * time.Second, Transport: tr}
		req, _ := http.NewRequest(http.MethodPut, "https://"+host+"/kordon-bench-probe", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/octet-stream")
		t0 := time.Now()
		resp, err := client.Do(req)
		elapsed := time.Since(t0)
		kbps := float64(len(payload)) / 1024.0 / elapsed.Seconds()
		if err != nil {
			t.Logf("%s: ERR after %.2fs (%.1f KB/s): %v", label, elapsed.Seconds(), kbps, err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		t.Logf("%s: HTTP %d | %.2fs | %.1f KB/s", label, resp.StatusCode, elapsed.Seconds(), kbps)
	}

	t.Log("=== BEFORE: Direct single-port PUT 1MB via winws2 ===")
	for i := 1; i <= 3; i++ {
		runPut(fmt.Sprintf("BEFORE #%d", i), "")
	}
	t.Log("=== AFTER: TCPBoost 12-port ECMP race PUT 1MB via relay ===")
	for i := 1; i <= 3; i++ {
		runPut(fmt.Sprintf("AFTER  #%d", i), relayAddr)
		st := relay.Status()
		t.Logf("  relay winner=%s rtt=%dms failovers=%d total=%d", st.LastWinnerIP, st.LastWinnerRTTMs, st.Failovers, st.TotalConns)
	}
}
