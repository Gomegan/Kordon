package anticheat

import (
	"runtime"
	"testing"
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
