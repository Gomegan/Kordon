package tgbridge

import (
	"context"
	"net"
	"strings"
	"time"

	"kordon/internal/dns"
)

const (
	h2TCPDialRace         = 6
	wsTCPDialRace         = 4
	h2TCPDialTimeout      = 3 * time.Second
	h2TLSHandshakeTimeout = 3500 * time.Millisecond
)

func tuneTCPSocket(conn net.Conn, bufBytes int) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		if bufBytes > 0 {
			_ = tc.SetReadBuffer(bufBytes)
			_ = tc.SetWriteBuffer(bufBytes)
		}
	}
}

// dialFastestTCP opens a TCPv4 connection using Happy-Eyeballs-style parallel SYN racing
// across resolved IPv4 addresses and distinct ephemeral source ports so Rostelecom/ISP ECMP
// port lotteries converge on a clean, low-RTT branch on the first attempt.
func dialFastestTCP(ctx context.Context, resolver *dns.Resolver, forceIP, host, port string, attempts, startOffset int, dialTimeout time.Duration, bufBytes int) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = h2TCPDialTimeout
	}

	var targets []string
	if forceIP != "" {
		targets = []string{forceIP}
	} else if ip := net.ParseIP(host); ip != nil {
		targets = []string{host}
		if ip.IsLoopback() {
			attempts = 1
		}
	} else if strings.EqualFold(host, "localhost") {
		targets = []string{host}
		attempts = 1
	} else if resolver != nil {
		resTimeout := dialTimeout
		if resTimeout > 2500*time.Millisecond {
			resTimeout = 2500 * time.Millisecond
		}
		resCtx, resCancel := context.WithTimeout(ctx, resTimeout)
		res, err := resolver.Resolve(resCtx, host, false)
		resCancel()
		if err == nil && len(res.IPs) > 0 {
			for _, ip := range res.IPs {
				if v4 := ip.To4(); v4 != nil {
					targets = append(targets, v4.String())
				}
			}
		}
	}
	if len(targets) == 0 {
		targets = []string{host}
	}

	if attempts < 1 {
		attempts = 1
	} else if attempts > 8 {
		attempts = 8
	}

	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	if attempts == 1 {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(targets[0], port))
		if err == nil {
			tuneTCPSocket(conn, bufBytes)
		}
		return conn, err
	}

	offset := startOffset % len(targets)
	if offset < 0 {
		offset += len(targets)
	}

	raceCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	type dialResult struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan dialResult, attempts)

	for i := 0; i < attempts; i++ {
		targetAddr := net.JoinHostPort(targets[(offset+i)%len(targets)], port)
		go func(addr string) {
			c, err := dialer.DialContext(raceCtx, "tcp4", addr)
			resCh <- dialResult{conn: c, err: err}
		}(targetAddr)
	}

	var lastErr error
	for received := 0; received < attempts; {
		r := <-resCh
		received++
		if r.err == nil && r.conn != nil {
			cancel()
			remaining := attempts - received
			if remaining > 0 {
				go func(rem int) {
					for j := 0; j < rem; j++ {
						if late := <-resCh; late.conn != nil {
							_ = late.conn.Close()
						}
					}
				}(remaining)
			}
			tuneTCPSocket(r.conn, bufBytes)
			return r.conn, nil
		}
		if r.err != nil {
			lastErr = r.err
		}
	}
	cancel()

	if lastErr == nil {
		lastErr = ctx.Err()
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, lastErr
}
