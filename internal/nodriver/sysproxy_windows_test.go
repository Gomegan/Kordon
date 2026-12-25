//go:build windows

package nodriver

import (
	"net"
	"testing"
)

func TestIsDeadLoopbackProxyServer(t *testing.T) {
	// 1. Live loopback listener -> NOT dead (false)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	liveAddr := ln.Addr().String()
	defer ln.Close()
	if isDeadLoopbackProxyServer(liveAddr) {
		t.Fatalf("expected live loopback proxy %s not to be flagged dead", liveAddr)
	}
	if isDeadLoopbackProxyServer("http=" + liveAddr + ";https=" + liveAddr) {
		t.Fatalf("expected live multi-proto loopback proxy not to be flagged dead")
	}

	// 2. Closed loopback port -> dead (true)
	lnClosed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	closedAddr := lnClosed.Addr().String()
	_ = lnClosed.Close()
	if !isDeadLoopbackProxyServer(closedAddr) {
		t.Fatalf("expected closed loopback proxy %s to be flagged dead", closedAddr)
	}
	if !isDeadLoopbackProxyServer("http=" + closedAddr + ";https=" + closedAddr) {
		t.Fatalf("expected closed multi-proto loopback proxy to be flagged dead")
	}

	// 3. Non-loopback corporate proxy -> NEVER treated as dead loopback (false)
	if isDeadLoopbackProxyServer("10.0.0.1:8080") {
		t.Fatalf("expected non-loopback proxy 10.0.0.1:8080 not to be flagged dead")
	}
	if isDeadLoopbackProxyServer("") {
		t.Fatalf("expected empty proxy server not to be flagged dead")
	}
}
