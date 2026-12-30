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

// IsSameLoopbackOrigin reports whether rawURL stays strictly on the same http loopback
// host+port origin as allowedBaseURL (used by WebView2 NavigationStarting guard).
func IsSameLoopbackOrigin(rawURL, allowedBaseURL string) bool {
	if !IsAllowedLoopbackUIURL(rawURL) || !IsAllowedLoopbackUIURL(allowedBaseURL) {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	base, err := url.Parse(strings.TrimSpace(allowedBaseURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
}
