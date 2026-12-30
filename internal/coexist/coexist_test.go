package coexist

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadAmbiStateValidationAndSanitization(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "coexistence.json")
	now := time.Now().Unix()

	alwaysAlive := func(pid uint32, updatedAt int64) bool { return pid == 5252 }

	// 1. Valid proxy_only payload with unknown future field & mixed invalid/public IPs
	payload := fmt.Sprintf(`{
		"version": 1,
		"runner_pid": 5252,
		"ui_pid": 6252,
		"updated_at_unix": %d,
		"mode": "proxy_only",
		"proxy_port": 17808,
		"tun_interface": null,
		"tun_ipv4_cidr": null,
		"tun_ipv6_cidr": null,
		"dns_ipv4": null,
		"future_field": "ignored",
		"server_ips": [
			"198.51.100.20",
			"130.49.189.21",
			"130.49.189.21",
			"127.0.0.1",
			"10.0.0.5",
			"192.168.1.1",
			"172.16.0.1",
			"100.64.0.1",
			"169.254.1.1",
			"0.0.0.0",
			"224.0.0.1",
			"255.255.255.255",
			"198.18.0.1",
			"240.0.0.1",
			"evil.example.com",
			"2001:4860:4860::8888",
			"::1",
			"fe80::1",
			"fc00::1"
		],
		"server_endpoints": [
			{"ip": "130.49.189.21", "port": 443, "proto": "TCP"},
			{"ip": "127.0.0.1", "port": 443, "proto": "tcp"},
			{"ip": "187.7.207.134", "port": 443, "proto": "udp"},
			{"ip": "187.7.207.134", "port": 0, "proto": "udp"},
			{"ip": "187.7.207.134", "port": 443, "proto": "icmp"}
		]
	}`, now)
	if err := os.WriteFile(p, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}

	st, ok := ReadAmbiState(p, alwaysAlive)
	if !ok || st == nil {
		t.Fatalf("expected valid AmbiState")
	}
	if st.Mode != "proxy_only" || st.ProxyPort != 17808 {
		t.Fatalf("unexpected mode/port: %s/%d", st.Mode, st.ProxyPort)
	}
	wantIPs := []string{"130.49.189.21", "198.51.100.20", "2001:4860:4860::8888"}
	if strings.Join(st.ServerIPs, ",") != strings.Join(wantIPs, ",") {
		t.Fatalf("unexpected sanitized server_ips: got %v, want %v", st.ServerIPs, wantIPs)
	}
	if len(st.ServerEndpoints) != 2 || st.ServerEndpoints[0].Proto != "tcp" || st.ServerEndpoints[1].Proto != "udp" {
		t.Fatalf("unexpected sanitized server_endpoints: %+v", st.ServerEndpoints)
	}

	// 2. Dead PID rejected
	if _, ok := ReadAmbiState(p, func(uint32, int64) bool { return false }); ok {
		t.Fatalf("expected dead PID to fail closed")
	}

	// 3. Valid tun payload accepted
	tunPayload := fmt.Sprintf(`{"version":1,"runner_pid":5252,"updated_at_unix":%d,"mode":"tun","proxy_port":17808,"tun_interface":"rfvpn-tun","tun_ipv4_cidr":"172.19.10.1/30","dns_ipv4":"172.19.10.2","server_ips":[],"server_endpoints":[]}`, now)
	if err := os.WriteFile(p, []byte(tunPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	stTun, ok := ReadAmbiState(p, alwaysAlive)
	if !ok || stTun.Mode != "tun" || stTun.TunInterface == nil || *stTun.TunInterface != "rfvpn-tun" {
		t.Fatalf("expected valid tun state, got ok=%v st=%+v", ok, stTun)
	}

	// 4. Wrong version / invalid mode rejected
	for _, bad := range []string{
		fmt.Sprintf(`{"version":2,"runner_pid":5252,"updated_at_unix":%d,"mode":"proxy_only"}`, now),
		fmt.Sprintf(`{"version":1,"runner_pid":5252,"updated_at_unix":%d,"mode":"bogus"}`, now),
		fmt.Sprintf(`{"version":1,"runner_pid":5252,"updated_at_unix":%d,"mode":"proxy_only"}`, now+3600),
	} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadAmbiState(p, alwaysAlive); ok {
			t.Fatalf("expected invalid payload rejected: %s", bad)
		}
	}

	// 5. >256 IPs rejected
	ips := make([]string, MaxServerEntries+1)
	for i := range ips {
		ips[i] = fmt.Sprintf("203.0.113.%d", (i%250)+1)
	}
	tooMany, _ := json.Marshal(map[string]any{
		"version":         1,
		"runner_pid":      5252,
		"updated_at_unix": now,
		"mode":            "proxy_only",
		"server_ips":      ips,
	})
	if err := os.WriteFile(p, tooMany, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadAmbiState(p, alwaysAlive); ok {
		t.Fatalf("expected >256 server_ips rejected")
	}

	// 6. Oversized (>32 KiB) file rejected
	oversized := bytes.Repeat([]byte(" "), MaxMarkerBytes+1)
	if err := os.WriteFile(p, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := ReadAmbiState(p, alwaysAlive); ok {
		t.Fatalf("expected oversized marker rejected")
	}
}

func TestWriteReadRemoveKordonState(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "Kordon", "coexistence.json")
	in := KordonState{
		IfIdxIsolated:          true,
		BoundNICIfIndex:        3,
		DNSPaused:              true,
		ExcludeServerIPsActive: true,
	}
	if err := WriteKordonState(p, in); err != nil {
		t.Fatalf("WriteKordonState failed: %v", err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	var out KordonState
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if out.Version != 1 || out.PID == 0 || !out.IfIdxIsolated || out.BoundNICIfIndex != 3 || !out.DNSPaused || !out.ExcludeServerIPsActive || out.UpdatedAtUnix <= 0 {
		t.Fatalf("unexpected written KordonState: %+v", out)
	}
	RemoveKordonState(p)
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("expected marker removed, stat err=%v", err)
	}
}

func TestReadLiveAmbiMarkerIfPresent(t *testing.T) {
	p := AmbiMarkerPath()
	if p == "" {
		t.Skip("LOCALAPPDATA unset")
	}
	if _, err := os.Stat(p); err != nil {
		t.Skip("no live Ambi coexistence.json present")
	}
	st, ok := ReadAmbiState(p, nil)
	if !ok || st == nil {
		t.Fatalf("live %s failed ReadAmbiState validation (check runner_pid verification!)", p)
	}
	t.Logf("Verified live Ambi marker: mode=%s proxy_port=%d runner_pid=%d server_ips=%d endpoints=%d",
		st.Mode, st.ProxyPort, st.RunnerPID, len(st.ServerIPs), len(st.ServerEndpoints))
}

func TestStateFingerprintTracksPortCIDRAndEndpoints(t *testing.T) {
	cidr1 := "172.19.10.1/30"
	cidr2 := "172.19.10.5/30"
	base := &AmbiState{
		Mode:            "proxy_only",
		ProxyPort:       17808,
		TunIPv4CIDR:     &cidr1,
		ServerIPs:       []string{"198.51.100.10"},
		ServerEndpoints: []ServerEndpoint{{IP: "198.51.100.10", Port: 443, Proto: "tcp"}},
	}
	fpBase := StateFingerprint(base)

	p2 := *base
	p2.ProxyPort = 17809
	if StateFingerprint(&p2) == fpBase {
		t.Fatalf("expected fingerprint change when ProxyPort changes")
	}
	p3 := *base
	p3.TunIPv4CIDR = &cidr2
	if StateFingerprint(&p3) == fpBase {
		t.Fatalf("expected fingerprint change when TunIPv4CIDR changes")
	}
	p4 := *base
	p4.ServerEndpoints = []ServerEndpoint{{IP: "198.51.100.10", Port: 8443, Proto: "udp"}}
	if StateFingerprint(&p4) == fpBase {
		t.Fatalf("expected fingerprint change when ServerEndpoints changes")
	}
}
