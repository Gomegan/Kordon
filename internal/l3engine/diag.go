package l3engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"kordon/internal/dns"
)

// RunBaselineDiagnostics tests the raw ISP network WITHOUT winws2 active:
// - Direct TLS/HTTP across RU, YouTube, Discord+Photos, Fortnite, Cloudflare 16-20KB, wintun.net, Telegram IP
// - DoH upstreams (Quad9, Google, Cloudflare) + ECH+split capability
// - UDP/STUN (Discord Voice / NAT discovery)
// - Cloudflare WARP MASQUE UDP ports (443, 500, 4500, 2408)
func RunBaselineDiagnostics(ctx context.Context, resolver *dns.Resolver) {
	fmt.Println("=== [БЛОК 1] ДИАГНОСТИКА ЧИСТОГО ПРОВАЙДЕРА (БЕЗ VPN И БЕЗ WINWS2) ===")
	fmt.Printf("Время: %s\n\n", time.Now().Format("2006-01-02 15:04:05"))

	// 1. Direct TCP/TLS/16-20KB targets
	targets := append([]HealthTarget{
		{Class: "ru_direct", Name: "Yandex RU", Host: "ya.ru", Port: 443, Path: "/"},
		{Class: "ru_direct", Name: "VK RU", Host: "vk.com", Port: 443, Path: "/"},
	}, DefaultHealthTargets...)
	targets = append(targets,
		HealthTarget{Class: "16kb_test", Name: "Wintun.net (>36KB)", Host: "www.wintun.net", Port: 443, Path: "/builds/wintun-0.14.1.zip", Check32K: true},
		HealthTarget{Class: "social", Name: "Instagram", Host: "www.instagram.com", Port: 443, Path: "/"},
		HealthTarget{Class: "social", Name: "X (Twitter)", Host: "x.com", Port: 443, Path: "/"},
	)

	s := &Synthesizer{Resolver: resolver}
	results := s.probeTargets(ctx, targets)

	fmt.Printf("%-11s %-24s %-45s %-6s %-8s %-8s %s\n", "КЛАСС", "ЦЕЛЬ", "ХОСТ", "ПРЯМО", "ПИНГ", "БАЙТЫ", "ОШИБКА")
	fmt.Println("--------------------------------------------------------------------------------------------------------------------------------")
	for _, r := range results {
		st := "FAIL"
		lat := "-"
		if r.OK {
			st = "OK"
			lat = fmt.Sprintf("%dms", r.LatencyMs)
		}
		errMsg := r.Error
		if len(errMsg) > 45 {
			errMsg = errMsg[:45] + "..."
		}
		fmt.Printf("%-11s %-24s %-45s %-6s %-8s %-8d %s\n", r.Class, r.Name, r.Host, st, lat, r.BytesRead, errMsg)
	}

	// 2. Raw TCP check on Telegram DCs
	fmt.Println("\n--- Проверка Telegram DC (сырые IP TCP 443) ---")
	for _, ip := range []string{"149.154.167.50:443", "149.154.175.53:443", "91.108.56.168:443"} {
		st := time.Now()
		c, err := net.DialTimeout("tcp", ip, 2500*time.Millisecond)
		if err != nil {
			fmt.Printf("  %-22s -> FAIL (%v)\n", ip, err)
		} else {
			c.Close()
			fmt.Printf("  %-22s -> TCP SYN-ACK OK (%dms)\n", ip, time.Since(st).Milliseconds())
		}
	}

	// 3. ECH + tls_rec_split_sni check (without WinDivert)
	fmt.Println("\n--- Проверка ECH + tls_rec_split_sni (без драйверов) ---")
	if cfECH, err := resolver.Resolve(ctx, "cloudflare-ech.com", false); err != nil || len(cfECH.ECHConfigs) == 0 {
		fmt.Printf("  cloudflare-ech.com ECH fetch FAIL: %v\n", err)
	} else {
		fmt.Printf("  cloudflare-ech.com ECH fetched OK (%d bytes, source=%s)\n", len(cfECH.ECHConfigs), cfECH.Source)
		for _, host := range []string{"discord.com", "gateway.discord.gg", "media.discordapp.net", "api.cloudflareclient.com"} {
			dr, derr := resolver.Resolve(ctx, host, false)
			if derr != nil || len(dr.IPs) == 0 {
				fmt.Printf("  %-26s -> DNS FAIL: %v\n", host, derr)
				continue
			}
			ms, err := testECHSplit(ctx, dr.IPs[0].String(), host, cfECH.ECHConfigs)
			if err != nil {
				fmt.Printf("  %-26s (%s) -> FAIL: %v\n", host, dr.IPs[0], err)
			} else {
				fmt.Printf("  %-26s (%s) -> OK (%dms)\n", host, dr.IPs[0], ms)
			}
		}
	}

	// 4. UDP / STUN (Discord Voice baseline)
	fmt.Println("\n--- Проверка UDP STUN (базовая проходимость UDP для голоса) ---")
	stunServers := []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}
	// RFC 5389 STUN Binding Request (20 bytes)
	stunReq := []byte{
		0x00, 0x01, 0x00, 0x00,
		0x21, 0x12, 0xA4, 0x42,
		0x4B, 0x4F, 0x52, 0x44, 0x4F, 0x4E, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
	}
	for _, srv := range stunServers {
		c, err := net.DialTimeout("udp4", srv, 2*time.Second)
		if err != nil {
			fmt.Printf("  %-28s -> DIAL ERR: %v\n", srv, err)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		st := time.Now()
		_, _ = c.Write(stunReq)
		buf := make([]byte, 512)
		n, rerr := c.Read(buf)
		c.Close()
		if rerr != nil {
			fmt.Printf("  %-28s -> UDP DROP (%v)\n", srv, rerr)
		} else {
			fmt.Printf("  %-28s -> STUN OK (%d bytes in %dms)\n", srv, n, time.Since(st).Milliseconds())
		}
	}

	// 5. Cloudflare WARP MASQUE UDP reachability (QUIC Version Negotiation on clean ISP!)
	fmt.Println("\n--- Проверка Cloudflare WARP UDP портов на чистом провайдере ---")
	quicProbe := make([]byte, 1200)
	quicProbe[0] = 0xC0
	quicProbe[1], quicProbe[2], quicProbe[3], quicProbe[4] = 0x0a, 0x0a, 0x0a, 0x0a
	quicProbe[5] = 8
	copy(quicProbe[6:14], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	quicProbe[14] = 8
	copy(quicProbe[15:23], []byte{9, 8, 7, 6, 5, 4, 3, 2})

	eps := []string{
		"162.159.198.1:443", "162.159.198.1:500", "162.159.198.1:4500", "162.159.198.1:2408",
		"162.159.197.1:443", "188.114.96.1:443", "188.114.96.1:4500",
	}
	var wg sync.WaitGroup
	lines := make([]string, len(eps))
	for i, ep := range eps {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			c, err := net.DialTimeout("udp4", addr, 2*time.Second)
			if err != nil {
				lines[idx] = fmt.Sprintf("  %-22s -> ERR: %v", addr, err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			st := time.Now()
			_, _ = c.Write(quicProbe)
			buf := make([]byte, 512)
			n, rerr := c.Read(buf)
			if rerr != nil {
				lines[idx] = fmt.Sprintf("  %-22s -> DROP (timeout)", addr)
			} else {
				lines[idx] = fmt.Sprintf("  %-22s -> OPEN (%d bytes in %dms)", addr, n, time.Since(st).Milliseconds())
			}
		}(i, ep)
	}
	wg.Wait()
	for _, l := range lines {
		fmt.Println(l)
	}
	fmt.Println()
}

type splitFirstConn struct {
	net.Conn
	done bool
}

func (c *splitFirstConn) Write(p []byte) (int, error) {
	if !c.done && len(p) > 40 && p[0] == 0x16 {
		c.done = true
		// Split TLS record into two valid TLS records cleanly (first 20 bytes + remainder)
		body := p[5:]
		mid := len(body) / 2
		var rec1, rec2 [5]byte
		rec1[0], rec1[1], rec1[2] = p[0], p[1], p[2]
		binary.BigEndian.PutUint16(rec1[3:5], uint16(mid))
		rec2[0], rec2[1], rec2[2] = p[0], p[1], p[2]
		binary.BigEndian.PutUint16(rec2[3:5], uint16(len(body)-mid))
		if _, err := c.Conn.Write(append(rec1[:], body[:mid]...)); err != nil {
			return 0, err
		}
		if _, err := c.Conn.Write(append(rec2[:], body[mid:]...)); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func testECHSplit(ctx context.Context, ip, host string, ech []byte) (int64, error) {
	start := time.Now()
	raw, err := (&net.Dialer{Timeout: 2500 * time.Millisecond}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(443)))
	if err != nil {
		return 0, err
	}
	defer raw.Close()

	tc := tls.Client(&splitFirstConn{Conn: raw}, &tls.Config{
		ServerName:                     host,
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: ech,
	})
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
	buf := make([]byte, 256)
	_, err = tc.Read(buf)
	if err != nil && err != io.EOF {
		return 0, err
	}
	return time.Since(start).Milliseconds(), nil
}
