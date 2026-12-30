package l3engine

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// NRPTMatch describes an external Windows NRPT rule intercepting a hostname outside Kordon DNS.
type NRPTMatch struct {
	Namespace string
	Servers   string
	Comment   string
}

var detectNRPTConflictFn = DetectNRPTConflict

func matchNRPTNamespace(host, ns string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns)), ".")
	if h == "" || n == "" || n == "." {
		return false
	}
	if strings.HasPrefix(n, ".") {
		return h == n[1:] || strings.HasSuffix(h, n)
	}
	return h == n
}

func isNRPTLoopbackServer(raw string) bool {
	s := strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.String() == "127.0.0.1" || addr.String() == "::1"
}

func parseNRPTServersIsExternal(servers string) bool {
	fields := strings.FieldsFunc(servers, func(r rune) bool {
		return r == ';' || r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	for _, f := range fields {
		s := strings.TrimSpace(f)
		if s == "" {
			continue
		}
		if !isNRPTLoopbackServer(s) {
			return true
		}
	}
	return false
}

func formatNRPTConflict(m *NRPTMatch) string {
	if m == nil {
		return ""
	}
	srv := strings.TrimSpace(m.Servers)
	cmt := strings.TrimSpace(m.Comment)
	if cmt != "" {
		return fmt.Sprintf("%s -> %s", cmt, srv)
	}
	return srv
}
