package tgbridge

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"kordon/internal/dns"
	"kordon/internal/netif"
)

func isPublicUnicastIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsLoopback() || v4.IsPrivate() || v4.IsUnspecified() ||
		v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsMulticast() {
		return false
	}
	if v4[0] == 0 ||
		(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
		(v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
		(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
		(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
		(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) ||
		v4[0] >= 240 {
		return false
	}
	return true
}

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
	isLoopbackTarget := false
	if forceIP != "" {
		parsedForce := net.ParseIP(strings.TrimSpace(forceIP))
		if parsedForce == nil || (!parsedForce.IsLoopback() && !isPublicUnicastIPv4(parsedForce)) {
			return nil, errors.New("tgbridge: refused non-public dial target IP")
		}
		targets = []string{parsedForce.String()}
		isLoopbackTarget = parsedForce.IsLoopback()
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			targets = []string{host}
			attempts = 1
			isLoopbackTarget = true
		} else if isPublicUnicastIPv4(ip) {
			targets = []string{ip.To4().String()}
		} else {
			return nil, errors.New("tgbridge: refused non-public literal IP")
		}
	} else if strings.EqualFold(host, "localhost") {
		targets = []string{host}
		attempts = 1
		isLoopbackTarget = true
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
				if isPublicUnicastIPv4(ip) {
					targets = append(targets, ip.To4().String())
				}
			}
		}
		if len(targets) == 0 {
			return nil, errors.New("tgbridge: no public IPv4 targets resolved")
		}
	} else {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if isPublicUnicastIPv4(a.IP) {
				targets = append(targets, a.IP.To4().String())
			}
		}
		if len(targets) == 0 {
			return nil, errors.New("tgbridge: no public IPv4 targets resolved")
		}
	}

	if attempts < 1 {
		attempts = 1
	} else if attempts > 8 {
		attempts = 8
	}

	var boundIf uint32
	if resolver != nil && !isLoopbackTarget {
		boundIf = resolver.BoundIfIndex()
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
		Control:   netif.ControlBindPublicDial(boundIf),
	}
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
