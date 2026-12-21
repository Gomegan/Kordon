package tgbridge

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"kordon/internal/dns"
)

const (
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsOpCont     = 0x0
	wsOpText     = 0x1
	wsOpBinary   = 0x2
	wsOpClose    = 0x8
	wsOpPing     = 0x9
	wsOpPong     = 0xA
	wsMaxPayload = 16 * 1024 * 1024
)

// wsConn is a minimal, zero-dependency RFC 6455 binary WebSocket client built on stdlib net/tls.
type wsConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	closed  bool
}

func dialWebSocket(ctx context.Context, resolver *dns.Resolver, host, path string, secure bool, timeout time.Duration) (*wsConn, error) {
	return dialWebSocketTarget(ctx, resolver, "", host, host, path, secure, timeout)
}

func dialWebSocketDirect(ctx context.Context, dialIP, hostHeader, sni, path string, secure bool, timeout time.Duration) (*wsConn, error) {
	if sni == "" {
		sni = hostHeader
	}
	return dialWebSocketTarget(ctx, nil, dialIP, hostHeader, sni, path, secure, timeout)
}

func dialWebSocketTarget(ctx context.Context, resolver *dns.Resolver, forceIP, host, sni, path string, secure bool, timeout time.Duration) (*wsConn, error) {
	if path == "" {
		path = "/apiws"
	}
	if sni == "" {
		sni = host
	}
	port := "443"
	if !secure {
		port = "80"
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Resolve via Kordon's DoH resolver when available so ISP DNS poisoning never hijacks CF domains
	dialAddr := net.JoinHostPort(host, port)
	if forceIP != "" {
		dialAddr = net.JoinHostPort(forceIP, port)
	} else if resolver != nil && net.ParseIP(host) == nil {
		if res, err := resolver.Resolve(dialCtx, host, false); err == nil && len(res.IPs) > 0 {
			for _, ip := range res.IPs {
				if v4 := ip.To4(); v4 != nil {
					dialAddr = net.JoinHostPort(v4.String(), port)
					break
				}
			}
		}
	}

	raw, err := (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext(dialCtx, "tcp4", dialAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(1024 * 1024)
		_ = tc.SetWriteBuffer(1024 * 1024)
	}

	var conn net.Conn = raw
	if secure {
		tlsCfg := tgBridgeTLSConfig(sni, []string{"http/1.1"})
		if sni != host {
			// SNI fronting mode (e.g. sprinthost.ru -> Telegram 149.154.167.220):
			// TLS SNI disguises the flow while peer certificate is strictly verified against real Telegram host.
			tlsCfg.InsecureSkipVerify = true
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("ws tls: missing peer certificates")
				}
				inter := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					inter.AddCert(cert)
				}
				_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
					DNSName:       host,
					Intermediates: inter,
				})
				return err
			}
		}
		tlsConn := tls.Client(raw, tlsCfg)
		_ = raw.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		conn = tlsConn
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Protocol: binary\r\n"+
			"Origin: https://web.telegram.org\r\n"+
			"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\r\n",
		path, host, wsKey,
	)

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("ws upgrade HTTP %d", resp.StatusCode)
	}
	h := sha1.Sum([]byte(wsKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != wantAccept {
		_ = conn.Close()
		return nil, fmt.Errorf("ws bad Sec-WebSocket-Accept")
	}
	_ = conn.SetDeadline(time.Time{})

	return &wsConn{conn: conn, br: br}, nil
}

func (w *wsConn) SendBinary(payload []byte) error {
	return w.writeFrame(wsOpBinary, payload)
}

// SendPing transmits an RFC 6455 Ping frame so Cloudflare never drops long-lived idle Telegram chats.
func (w *wsConn) SendPing() error {
	return w.writeFrame(wsOpPing, nil)
}

func (w *wsConn) IsClosed() bool {
	w.writeMu.Lock()
	c := w.closed
	w.writeMu.Unlock()
	return c
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed {
		return net.ErrClosed
	}

	plen := len(payload)
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F) // FIN=1
	n := 2
	switch {
	case plen < 126:
		hdr[1] = 0x80 | byte(plen) // MASK=1
	case plen <= 0xFFFF:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(plen))
		n = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(plen))
		n = 10
	}

	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[n:n+4], mask[:])
	n += 4

	frame := make([]byte, n+plen)
	copy(frame[:n], hdr[:n])
	for i := 0; i < plen; i++ {
		frame[n+i] = payload[i] ^ mask[i&3]
	}

	_ = w.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := w.conn.Write(frame)
	_ = w.conn.SetWriteDeadline(time.Time{})
	return err
}

func (w *wsConn) RecvBinary() ([]byte, error) {
	var fragBuf []byte
	for {
		var h2 [2]byte
		if _, err := io.ReadFull(w.br, h2[:]); err != nil {
			return nil, err
		}
		fin := (h2[0] & 0x80) != 0
		op := h2[0] & 0x0F
		masked := (h2[1] & 0x80) != 0
		plen := uint64(h2[1] & 0x7F)

		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}
		if plen > wsMaxPayload {
			return nil, errors.New("ws frame exceeds max payload")
		}

		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}

		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i&3]
				}
			}
		}

		switch op {
		case wsOpPing:
			_ = w.writeFrame(wsOpPong, payload)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			return nil, io.EOF
		case wsOpBinary, wsOpText:
			if fin && len(fragBuf) == 0 {
				return payload, nil
			}
			fragBuf = append(fragBuf[:0], payload...)
			if fin {
				out := append([]byte(nil), fragBuf...)
				fragBuf = fragBuf[:0]
				return out, nil
			}
		case wsOpCont:
			if uint64(len(fragBuf))+uint64(len(payload)) > wsMaxPayload {
				return nil, errors.New("ws fragmented message exceeds max payload")
			}
			fragBuf = append(fragBuf, payload...)
			if fin {
				out := append([]byte(nil), fragBuf...)
				fragBuf = fragBuf[:0]
				return out, nil
			}
		}
	}
}

func (w *wsConn) Close() error {
	w.writeMu.Lock()
	if w.closed {
		w.writeMu.Unlock()
		return nil
	}
	w.closed = true
	w.writeMu.Unlock()
	return w.conn.Close()
}
