package anticheat

import (
	"runtime"
	"testing"
	"time"
)

func TestListProcessNamesLowerReturnsRunningProcesses(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	procs := listProcessNamesLower()
	if len(procs) < 5 {
		t.Fatalf("expected at least 5 running Windows processes from CreateToolhelp32Snapshot, got %d", len(procs))
	}
}

func TestDetectActiveVPNIncludesSoftEtherAndDeduplicates(t *testing.T) {
	procs := map[string]struct{}{
		"vpnclient_x64.exe": {},
		"vpnclient_x86.exe": {},
		"hiddify.exe":       {},
	}
	got := detectActiveVPNFromMap(procs)
	if got != "Hiddify VPN, SoftEther VPN" {
		t.Fatalf("unexpected detected VPN string: %q", got)
	}
	if empty := detectActiveVPNFromMap(map[string]struct{}{"fortniteclient-win64-shipping.exe": {}}); empty != "" {
		t.Fatalf("expected no VPN detected for game process, got %q", empty)
	}
}

func TestFilterCoexistingVPNs(t *testing.T) {
	cases := []struct {
		active string
		coex   string
		want   string
	}{
		{"Ambi VPN, sing-box TUN, Xray VPN", "Ambi VPN", ""},
		{"Ambi VPN, sing-box TUN, WireGuard", "Ambi VPN", "WireGuard"},
		{"Ambi VPN", "", "Ambi VPN"},
		{"WireGuard", "Ambi VPN", "WireGuard"},
		{"", "Ambi VPN", ""},
	}
	for _, tc := range cases {
		if got := FilterCoexistingVPNs(tc.active, tc.coex); got != tc.want {
			t.Errorf("FilterCoexistingVPNs(%q, %q) = %q, want %q", tc.active, tc.coex, got, tc.want)
		}
	}
}

func TestDetectConflictingServicesNativeSCM(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	started := time.Now()
	_ = detectConflictingServices()
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("expected native Win32 SCM check (<200ms, zero sc.exe spawns), took %v", elapsed)
	}
}

func TestAmbiRunnerDetectionAndServiceList(t *testing.T) {
	got := detectActiveVPNFromMap(map[string]struct{}{"rf-vpn-runner.exe": {}})
	if got != "Ambi VPN" {
		t.Fatalf("expected rf-vpn-runner.exe to be detected as %q, got %q", "Ambi VPN", got)
	}

	checked := map[string]bool{}
	for _, spec := range knownVPNSpecs {
		if spec.exe != "ambi.exe" && spec.exe != "rf-vpn-runner.exe" {
			continue
		}
		foundSvc := false
		for _, svc := range spec.services {
			if svc == "AmbiService" {
				foundSvc = true
				break
			}
		}
		if !foundSvc {
			t.Fatalf("expected %s vpnSpec to include AmbiService, got %v", spec.exe, spec.services)
		}
		checked[spec.exe] = true
	}
	if !checked["ambi.exe"] || !checked["rf-vpn-runner.exe"] {
		t.Fatalf("missing ambi.exe or rf-vpn-runner.exe in knownVPNSpecs: %v", checked)
	}
}
