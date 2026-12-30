package tcpboost

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestWaveCTCPBoostValidationAndIfGen(t *testing.T) {
	// 1. filterPublicIPv4 rejects 0/8 and TEST-NET-1/2/3
	got := filterPublicIPv4([]string{"0.1.2.3", "192.0.2.1", "198.51.100.2", "203.0.113.3", "93.184.216.34"})
	if len(got) != 1 || got[0] != "93.184.216.34" {
		t.Fatalf("unexpected filterPublicIPv4 output: %v", got)
	}

	// 2. tryServerHello rejects non-TLS HTTP stub page and accepts 0x16 0x03
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 128)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\n\r\nblocked"))
	}()
	if _, err := tryServerHello(dialResult{conn: c1}, []byte("hello"), time.Second); err == nil {
		t.Errorf("expected tryServerHello to reject non-TLS HTTP stub")
	}
	_ = c1.Close()

	c3, c4 := net.Pipe()
	testDone := make(chan struct{})
	go func() {
		defer c4.Close()
		buf := make([]byte, 128)
		_, _ = c4.Read(buf)
		_, _ = c4.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
		<-testDone
	}()
	if sh, err := tryServerHello(dialResult{conn: c3}, []byte("hello"), time.Second); err != nil || len(sh) != 7 {
		t.Errorf("expected tryServerHello to accept 0x16 0x03, got len=%d err=%v", len(sh), err)
	}
	close(testDone)
	_ = c3.Close()

	// 3. SetBoundIfIndex increments ifGen
	r := New(nil)
	g0 := r.ifGen.Load()
	r.SetBoundIfIndex(7)
	if r.ifGen.Load() <= g0 {
		t.Errorf("expected SetBoundIfIndex to increment ifGen")
	}
}

func TestHandleConnCtxCancelDrainsBothDirections(t *testing.T) {
	r := New(nil)
	r.allowSet = map[string]struct{}{"example.com": {}}
	r.raceCandidates = 1
	r.resolveHook = func(ctx context.Context, host string) ([]string, error) {
		return []string{"93.184.216.34"}, nil
	}
	upClient, upServer := net.Pipe()
	defer upServer.Close()
	r.dialHook = func(ctx context.Context, ip, port string) (net.Conn, error) {
		return upClient, nil
	}
	go func() {
		buf := make([]byte, 256)
		_, _ = upServer.Read(buf)
		_, _ = upServer.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00})
		// Keep reading until closed by handleConn cancellation.
		for {
			if _, err := upServer.Read(buf); err != nil {
				return
			}
		}
	}()

	cliConn, cliPeer := net.Pipe()
	defer cliPeer.Close()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.handleConn(ctx, cliConn)
	}()

	ch := buildFuzzClientHello("example.com")
	if _, err := cliPeer.Write(ch); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	sh := make([]byte, 7)
	_ = cliPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cliPeer.Read(sh); err != nil {
		t.Fatalf("read ServerHello: %v", err)
	}
	// Cancel mid-relay while both directions are idle/open; handleConn must drain both copyDir goroutines promptly.
	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("handleConn did not exit promptly on ctx cancel")
	}
}
