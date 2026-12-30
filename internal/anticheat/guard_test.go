package anticheat

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestListProcessNamesLowerReturnsRunningProcesses(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	procs, err := listProcessNamesLower()
	if err != nil {
		t.Fatalf("listProcessNamesLower failed: %v", err)
	}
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

func TestScanOnceFailsSafeOnProcessListError(t *testing.T) {
	orig := listProcessesFn
	listProcessesFn = func() (map[string]struct{}, error) {
		return nil, errors.New("toolhelp snapshot failed")
	}
	defer func() { listProcessesFn = orig }()

	g := NewGuard()
	g.mu.Lock()
	g.detectedAntiCheat = "Riot Vanguard"
	g.activeGame = "Fortnite"
	g.activeVPN = "Ambi VPN"
	g.mu.Unlock()

	st := g.ScanOnce()
	if st.DetectedAntiCheat != "Riot Vanguard" || st.ActiveGame != "Fortnite" || st.ActiveVPN != "Ambi VPN" {
		t.Fatalf("expected previous status preserved on list error (fail-safe), got %+v", st)
	}
}

func TestActiveGameDetectionIncludesMinecraftAndCSGO(t *testing.T) {
	orig := listProcessesFn
	defer func() { listProcessesFn = orig }()

	for _, exe := range []string{"minecraft.windows.exe", "minecraft.exe", "windows10universal.exe", "csgo.exe"} {
		listProcessesFn = func() (map[string]struct{}, error) {
			return map[string]struct{}{exe: {}}, nil
		}
		g := NewGuard()
		st := g.ScanOnce()
		if st.ActiveGame == "" {
			t.Errorf("expected %s detected as active game", exe)
		}
	}
}
