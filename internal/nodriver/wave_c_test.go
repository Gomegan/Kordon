package nodriver

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWaveCProxySSRFAndHopByHop(t *testing.T) {
	prx := NewProxy()
	addr, err := prx.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer prx.Stop()

	sendRaw := func(req string) string {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(c, req)
		line, _ := bufio.NewReader(c).ReadString('\n')
		return line
	}

	for _, req := range []string{
		"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
		"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
		"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n",
		"GET http://127.0.0.1:80/secret HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n",
	} {
		line := sendRaw(req)
		if !strings.Contains(line, "403") {
			t.Errorf("expected 403 Forbidden for %q, got %q", strings.TrimSpace(strings.Split(req, "\r\n")[0]), line)
		}
	}

	if !isHopByHopHeader("Proxy-Authorization") || !isHopByHopHeader("Connection") || isHopByHopHeader("User-Agent") {
		t.Errorf("unexpected isHopByHopHeader results")
	}
}

func TestPlainHTTPChunkedPOSTPreservesBody(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = w.Write(body)
	}))
	defer origin.Close()

	prx := NewProxy()
	prx.allowPrivate = true
	addr, err := prx.Start("127.0.0.1:0", nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer prx.Stop()

	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	hostPort := strings.TrimPrefix(origin.URL, "http://")
	rawReq := "POST " + origin.URL + "/upload HTTP/1.1\r\n" +
		"Host: " + hostPort + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: close\r\n\r\n" +
		"5\r\nhello\r\n" +
		"7\r\n world!\r\n" +
		"0\r\n\r\n"
	if _, err := io.WriteString(c, rawReq); err != nil {
		t.Fatalf("write chunked req: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read resp body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(got) != "hello world!" {
		t.Fatalf("chunked POST failed: status=%d body=%q", resp.StatusCode, string(got))
	}
}
