package netif

import (
	"runtime"
	"testing"
)

func TestIsVirtualOrVPNInterface(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"rfvpn-tun", true},
		{"WireGuard Tunnel", true},
		{"CloudflareWARP", true},
		{"vEthernet (Default Switch)", true},
		{"sing-tun", true},
		{"Tailscale", true},
		{"VMware Network Adapter VMnet1", true},
		{"VirtualBox Host-Only Network", true},
		{"Bluetooth Network Connection", true},
		{"Npcap Loopback Adapter", true},
		{"Ethernet", false},
		{"Wi-Fi", false},
		{"Беспроводная сеть", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsVirtualOrVPNInterface(tc.name); got != tc.want {
			t.Errorf("IsVirtualOrVPNInterface(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDetectPhysicalInterfaceAndBindUDP(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only live NIC test")
	}
	ifIdx, alias := DetectPhysicalInterface()
	if ifIdx == 0 || alias == "" {
		t.Fatalf("expected non-zero physical interface, got idx=%d alias=%q", ifIdx, alias)
	}
	if IsVirtualOrVPNInterface(alias) {
		t.Fatalf("DetectPhysicalInterface returned VPN/virtual adapter %q (idx=%d)", alias, ifIdx)
	}
	t.Logf("Detected physical NIC: %q (ifIdx=%d)", alias, ifIdx)

	conn, err := ListenBoundUDP4(0, ifIdx)
	if err != nil {
		t.Fatalf("ListenBoundUDP4(0, %d) failed: %v", ifIdx, err)
	}
	_ = conn.Close()
}
