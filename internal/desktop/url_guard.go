package desktop

import (
	"net"
	"net/url"
	"strings"
)

// IsAllowedLoopbackUIURL strictly allows only credential-free plain HTTP loopback URLs
// (127.0.0.1, ::1, or localhost) for the isolated WebView2 child window process.
func IsAllowedLoopbackUIURL(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || u.User != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
