package coexist

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaVersion is the agreed Ambi <-> Kordon coexistence marker schema version.
	SchemaVersion = 1
	// MaxMarkerBytes caps marker file size (32 KiB) for fail-closed parsing.
	MaxMarkerBytes = 32 * 1024
	// MaxServerEntries caps server_ips and server_endpoints array lengths for fail-closed parsing.
	MaxServerEntries = 256
)

// ServerEndpoint describes one resolved VPN server endpoint published by Ambi.
type ServerEndpoint struct {
	IP    string `json:"ip"`
	Port  uint16 `json:"port"`
	Proto string `json:"proto"` // "tcp" | "udp"
}

// AmbiState represents %LOCALAPPDATA%\Ambi\coexistence.json (v1, no secrets).
type AmbiState struct {
	Version         int              `json:"version"`
	RunnerPID       uint32           `json:"runner_pid"`
	UIPID           *uint32          `json:"ui_pid"`
	UpdatedAtUnix   int64            `json:"updated_at_unix"`
	Mode            string           `json:"mode"` // "proxy_only" | "sysproxy" | "tun"
	ProxyPort       uint16           `json:"proxy_port"`
	TunInterface    *string          `json:"tun_interface"`
	TunIPv4CIDR     *string          `json:"tun_ipv4_cidr"`
	TunIPv6CIDR     *string          `json:"tun_ipv6_cidr"`
	DNSIPv4         *string          `json:"dns_ipv4"`
	ServerIPs       []string         `json:"server_ips"`
	ServerEndpoints []ServerEndpoint `json:"server_endpoints"`
}

// KordonState represents %LOCALAPPDATA%\Kordon\coexistence.json (v1, no secrets).
type KordonState struct {
	Version                int    `json:"version"`
	PID                    uint32 `json:"pid"`
	UpdatedAtUnix          int64  `json:"updated_at_unix"`
	IfIdxIsolated          bool   `json:"ifidx_isolated"`
	BoundNICIfIndex        uint32 `json:"bound_nic_ifindex"`
	DNSPaused              bool   `json:"dns_paused"`
	ExcludeServerIPsActive bool   `json:"exclude_server_ips_active"`
}

var (
	// pre-parsed non-standard non-public IPv4 blocks (RFC1918/loopback/link-local handled by net.IP helpers)
	cidrThisNet = mustParseCIDR("0.0.0.0/8")
	cidrCGNAT   = mustParseCIDR("100.64.0.0/10")
	cidrBench   = mustParseCIDR("198.18.0.0/15")
	cidrFuture  = mustParseCIDR("240.0.0.0/4")
	cidrBcast   = mustParseCIDR("255.255.255.255/32")
)

func mustParseCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// AmbiMarkerPath returns %LOCALAPPDATA%\Ambi\coexistence.json (or empty string if LOCALAPPDATA is unset).
func AmbiMarkerPath() string {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		return ""
	}
	return filepath.Join(base, "Ambi", "coexistence.json")
}

// KordonMarkerPath returns %LOCALAPPDATA%\Kordon\coexistence.json (or empty string if LOCALAPPDATA is unset).
func KordonMarkerPath() string {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		return ""
	}
	return filepath.Join(base, "Kordon", "coexistence.json")
}

// IsValidPublicUnicastIP validates that s is strictly an IP literal (never a domain) and represents
// a globally routable public unicast IPv4 or IPv6 address.
func IsValidPublicUnicastIP(s string) (net.IP, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "/") {
		return nil, false
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		if cidrThisNet.Contains(v4) || cidrCGNAT.Contains(v4) ||
			cidrBench.Contains(v4) || cidrFuture.Contains(v4) || cidrBcast.Contains(v4) {
			return nil, false
		}
		return v4, true
	}
	return ip.To16(), true
}

// ReadAmbiState reads and fail-closed validates Ambi's coexistence.json marker.
// If verifyPID is nil, the platform process verifier (checking liveness, allowed image basename,
// and creation time <= updatedAt+120) is used.
func ReadAmbiState(path string, verifyPID func(pid uint32, updatedAt int64) bool) (*AmbiState, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false
	}
	if isReparsePoint(filepath.Dir(path)) || isReparsePoint(path) {
		return nil, false
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, false
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, false
	}
	if fi.Size() <= 0 || fi.Size() > MaxMarkerBytes {
		return nil, false
	}

	raw, err := readFileBoundedNoReparse(path, MaxMarkerBytes)
	if err != nil || len(raw) == 0 || len(raw) > MaxMarkerBytes {
		return nil, false
	}

	var st AmbiState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, false
	}
	if st.Version != SchemaVersion {
		return nil, false
	}
	switch st.Mode {
	case "proxy_only", "sysproxy", "tun":
	default:
		return nil, false
	}
	if st.RunnerPID == 0 {
		return nil, false
	}
	if st.UpdatedAtUnix <= 0 || st.UpdatedAtUnix > time.Now().Unix()+300 {
		return nil, false
	}
	if len(st.ServerIPs) > MaxServerEntries || len(st.ServerEndpoints) > MaxServerEntries {
		return nil, false
	}

	if verifyPID == nil {
		verifyPID = verifyAmbiProcess
	}
	if !verifyPID(st.RunnerPID, st.UpdatedAtUnix) {
		return nil, false
	}

	// Sanitize, deduplicate, and deterministically sort server_ips
	seenIP := make(map[string]struct{}, len(st.ServerIPs))
	cleanIPs := make([]string, 0, len(st.ServerIPs))
	for _, rawIP := range st.ServerIPs {
		ip, ok := IsValidPublicUnicastIP(rawIP)
		if !ok {
			continue
		}
		norm := ip.String()
		if _, dup := seenIP[norm]; dup {
			continue
		}
		seenIP[norm] = struct{}{}
		cleanIPs = append(cleanIPs, norm)
	}
	sort.Strings(cleanIPs)
	st.ServerIPs = cleanIPs

	// Sanitize server_endpoints
	cleanEps := make([]ServerEndpoint, 0, len(st.ServerEndpoints))
	for _, ep := range st.ServerEndpoints {
		ip, ok := IsValidPublicUnicastIP(ep.IP)
		if !ok || ep.Port == 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(ep.Proto))
		if proto != "tcp" && proto != "udp" {
			continue
		}
		cleanEps = append(cleanEps, ServerEndpoint{
			IP:    ip.String(),
			Port:  ep.Port,
			Proto: proto,
		})
	}
	st.ServerEndpoints = cleanEps

	return &st, true
}

// WriteKordonState atomically publishes Kordon's coexistence.json marker without secrets.
func WriteKordonState(path string, st KordonState) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if isReparsePoint(dir) || isReparsePoint(path) {
		return fmt.Errorf("coexistence path is a reparse point: %s", path)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if isReparsePoint(dir) || isReparsePoint(path) {
		return fmt.Errorf("coexistence path is a reparse point: %s", path)
	}
	st.Version = SchemaVersion
	if st.PID == 0 {
		st.PID = uint32(os.Getpid())
	}
	if st.UpdatedAtUnix == 0 {
		st.UpdatedAtUnix = time.Now().Unix()
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxMarkerBytes {
		return fmt.Errorf("coexistence marker exceeds %d bytes", MaxMarkerBytes)
	}
	return atomicWriteFile(path, data)
}

// RemoveKordonState cleanly removes Kordon's coexistence marker on shutdown.
func RemoveKordonState(path string) {
	path = strings.TrimSpace(path)
	if path == "" || isReparsePoint(filepath.Dir(path)) || isReparsePoint(path) {
		return
	}
	_ = os.Remove(path)
}

// StateFingerprint returns a deterministic key covering the fields that affect Kordon's routing/isolation.
func StateFingerprint(st *AmbiState) string {
	if st == nil {
		return "inactive"
	}
	tun := ""
	if st.TunInterface != nil {
		tun = strings.TrimSpace(*st.TunInterface)
	}
	cidr := ""
	if st.TunIPv4CIDR != nil {
		cidr = strings.TrimSpace(*st.TunIPv4CIDR)
	}
	eps := make([]string, 0, len(st.ServerEndpoints))
	for _, ep := range st.ServerEndpoints {
		eps = append(eps, fmt.Sprintf("%s:%d/%s", ep.IP, ep.Port, ep.Proto))
	}
	sort.Strings(eps)
	return fmt.Sprintf("active|%s|%d|%s|%s|%s|%s", st.Mode, st.ProxyPort, tun, cidr, strings.Join(st.ServerIPs, ","), strings.Join(eps, ","))
}

// WatchAmbi polls path every 2 seconds and invokes onChange (debounced by 1.5s) whenever the
// effective Ambi coexistence state changes (including transitioning to nil when Ambi stops).
// Transient sharing/read errors keep the previous state longer instead of prematurely dropping TUN isolation.
func WatchAmbi(ctx context.Context, path string, initial *AmbiState, onChange func(st *AmbiState)) {
	if strings.TrimSpace(path) == "" || onChange == nil {
		return
	}
	lastApplied := StateFingerprint(initial)
	var pendingFP string
	var pendingState *AmbiState
	var pendingSince time.Time
	transientErrs := 0

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur, ok := ReadAmbiState(path, nil)
			if !ok {
				if _, statErr := os.Lstat(path); statErr != nil && !os.IsNotExist(statErr) {
					transientErrs++
					if transientErrs < 5 {
						continue
					}
				} else if statErr == nil && lastApplied != "inactive" {
					// File exists but temporarily failed read/JSON (e.g., mid-write sharing violation).
					transientErrs++
					if transientErrs < 4 {
						continue
					}
				}
				cur = nil
			} else {
				transientErrs = 0
			}
			fp := StateFingerprint(cur)
			if fp == lastApplied {
				pendingFP = ""
				pendingState = nil
				continue
			}
			now := time.Now()
			if fp != pendingFP {
				pendingFP = fp
				pendingState = cur
				pendingSince = now
				continue
			}
			if now.Sub(pendingSince) >= 1500*time.Millisecond {
				lastApplied = pendingFP
				toApply := pendingState
				pendingFP = ""
				pendingState = nil
				onChange(toApply)
			}
		}
	}
}
