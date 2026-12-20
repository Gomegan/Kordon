package gamefilter

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"unsafe"
)

func TestWinDivertAddressLayoutAndFilterCompilation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}

	// Verify exact WinDivert 2.2 WINDIVERT_ADDRESS size (80 bytes on x64)
	if sz := unsafe.Sizeof(wdAddress{}); sz != 80 {
		t.Fatalf("WINDIVERT_ADDRESS size mismatch: got %d, want 80", sz)
	}

	dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
	if _, err := os.Stat(dllPath); err != nil {
		t.Skipf("WinDivert.dll not found at %s: %v", dllPath, err)
	}

	// Test initial filter compilation (0 excluded flows) directly against real WinDivert.dll!
	f0 := BuildFilter(nil)
	if err := CompileFilter(dllPath, f0); err != nil {
		t.Fatalf("WinDivert rejected initial filter:\n%s\nerr: %v", f0, err)
	}

	// Test max dynamic excluded 5-tuple flows (16 active flows) directly against real WinDivert.dll!
	var flows []FlowTuple
	for i := 1; i <= MaxDynamicExcludedFlows; i++ {
		flows = append(flows, FlowTuple{
			SrcPort: uint16(51000 + i),
			DstIP:   fmt.Sprintf("18.184.20.%d", i),
			DstPort: uint16(9000 + i),
		})
	}
	fMax := BuildFilter(flows)
	if err := CompileFilter(dllPath, fMax); err != nil {
		t.Fatalf("WinDivert rejected %d-flow dynamic filter:\n%s\nerr: %v", MaxDynamicExcludedFlows, fMax, err)
	}

	// Verify combined Games + Discord Voice 0ms filter also compiles cleanly in WinDivert.dll
	fBoth := BuildFilterWithOptions(flows, Options{IncludeGames: true, IncludeDiscordVoice: true})
	if err := CompileFilter(dllPath, fBoth); err != nil {
		t.Fatalf("WinDivert rejected combined games+discord filter:\n%s\nerr: %v", fBoth, err)
	}
}

func TestBuildFakeUDPPacketMatchesWinDivertChecksums(t *testing.T) {
	// Build a sample outgoing IPv4+UDP packet (e.g. Fortnite client -> EU AWS server:9005)
	orig := make([]byte, 20+8+16)
	orig[0] = 0x45
	binary.BigEndian.PutUint16(orig[2:4], uint16(len(orig)))
	orig[8] = 128 // Windows default TTL
	orig[9] = 17  // UDP
	copy(orig[12:16], net.IPv4(192, 168, 1, 100).To4())
	copy(orig[16:20], net.IPv4(18, 184, 55, 12).To4())
	binary.BigEndian.PutUint16(orig[20:22], 54321)
	binary.BigEndian.PutUint16(orig[22:24], 9005)
	binary.BigEndian.PutUint16(orig[24:26], uint16(8+16))

	payload := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42}, 250) // 1250 bytes (same as ACTIVE_GAME_UDP.bin)
	fakePkt, dstIP, dstPort, ok := BuildFakeUDPPacket(orig, payload, 0x1337)
	if !ok {
		t.Fatalf("BuildFakeUDPPacket failed")
	}
	if !dstIP.Equal(net.IPv4(18, 184, 55, 12)) || dstPort != 9005 {
		t.Fatalf("unexpected 5-tuple: dst=%s:%d", dstIP, dstPort)
	}
	if len(fakePkt) != 20+8+1250 {
		t.Fatalf("unexpected fake packet length: %d", len(fakePkt))
	}

	// Cross-check our pure-Go IPv4 + UDP checksums against real WinDivertHelperCalcChecksums!
	if runtime.GOOS == "windows" {
		dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
		if _, err := os.Stat(dllPath); err == nil {
			wdCopy := append([]byte(nil), fakePkt...)
			wdCopy[10], wdCopy[11] = 0, 0
			wdCopy[26], wdCopy[27] = 0, 0
			if err := CalcChecksumsWithDLL(dllPath, wdCopy); err != nil {
				t.Fatalf("WinDivertHelperCalcChecksums failed: %v", err)
			}
			if fakePkt[10] != wdCopy[10] || fakePkt[11] != wdCopy[11] {
				t.Fatalf("IPv4 checksum mismatch: Go=%x%x WinDivert=%x%x", fakePkt[10], fakePkt[11], wdCopy[10], wdCopy[11])
			}
			if fakePkt[26] != wdCopy[26] || fakePkt[27] != wdCopy[27] {
				t.Fatalf("UDP checksum mismatch: Go=%x%x WinDivert=%x%x", fakePkt[26], fakePkt[27], wdCopy[26], wdCopy[27])
			}
		}
	}
}

func TestPortOwnerResolverAndNonGameExclusion(t *testing.T) {
	if !IsExcludedNonGameProcess("chrome.exe") || !IsExcludedNonGameProcess("qBittorrent.exe") || !IsExcludedNonGameProcess("Discord.exe") || !IsExcludedNonGameProcess("discorddevelopment.exe") {
		t.Fatalf("expected browsers/torrents/discord to be excluded from GameFilter")
	}
	if !IsDiscordProcess("discorddevelopment.exe") {
		t.Fatalf("expected IsDiscordProcess(discorddevelopment.exe)=true")
	}
	if !IsExcludedNonGameProcess("dota2.exe") || !IsExcludedNonGameProcess("cs2.exe") {
		t.Fatalf("expected Valve SDR games (dota2.exe, cs2.exe) to be excluded from GameFilter UDP fake injection")
	}
	for _, vpnExe := range []string{"vpnclient_x64.exe", "vpnclient_x86.exe", "hiddify.exe", "v2rayn.exe", "nekobox.exe", "amneziawg.exe", "clash-verge.exe", "outline.exe"} {
		if !IsExcludedNonGameProcess(vpnExe) {
			t.Fatalf("expected VPN client %s to be excluded from GameFilter UDP fake injection", vpnExe)
		}
	}
	for _, acExe := range []string{"vgc.exe", "vgtray.exe", "riotclientservices.exe", "valorant-win64-shipping.exe", "faceitclient.exe", "faceitservice.exe"} {
		if !IsExcludedNonGameProcess(acExe) {
			t.Fatalf("expected anti-cheat/Riot process %s to be excluded from GameFilter UDP fake injection", acExe)
		}
	}
	if IsExcludedNonGameProcess("fortniteclient-win64-shipping.exe") || IsExcludedNonGameProcess("new_indie_game.exe") {
		t.Fatalf("expected non-SDR games to NOT be excluded from GameFilter")
	}

	if runtime.GOOS != "windows" {
		return
	}
	// Open a real ephemeral UDP socket and verify GetExtendedUdpTable resolves it to our own test process!
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	res := newPortOwnerResolver()
	exe := res.OwnerExe(port)
	if exe == "" {
		t.Fatalf("expected GetExtendedUdpTable to resolve owner exe for local UDP port %d, got empty string", port)
	}

	// Open a second socket 20ms later (well inside the old 250ms blind window) and verify immediate resolution.
	time.Sleep(20 * time.Millisecond)
	pc2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen second udp4: %v", err)
	}
	defer pc2.Close()
	port2 := uint16(pc2.LocalAddr().(*net.UDPAddr).Port)
	if exe2 := res.OwnerExe(port2); exe2 == "" {
		t.Fatalf("expected immediate miss refresh for newly opened UDP port %d (no 250ms blind window)", port2)
	}
}

func TestDiscordDiscoveryAndECMPNATPackets(t *testing.T) {
	// Build a valid IPv4+UDP packet carrying a 74-byte Discord IP Discovery request
	reqPayload := BuildDiscordDiscoveryRequest(5665)
	if len(reqPayload) != 74 {
		t.Fatalf("expected 74-byte discovery request, got %d", len(reqPayload))
	}

	buildIPv4UDP := func(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 128
		pkt[9] = 17
		copy(pkt[12:16], srcIP.To4())
		copy(pkt[16:20], dstIP.To4())
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(pkt[12:16], pkt[16:20], pkt[20:]))
		return pkt
	}

	discPkt := buildIPv4UDP(net.IPv4(192, 168, 0, 100), net.IPv4(104, 29, 146, 69), 57085, 19333, reqPayload)
	if !IsDiscordDiscoveryPacket(discPkt) {
		t.Fatalf("expected IsDiscordDiscoveryPacket=true for 74-byte IP Discovery request")
	}

	// Ensure regular RTP audio packet (first byte 0x80) NEVER falsely matches IP Discovery!
	rtpPayload := make([]byte, 74)
	rtpPayload[0] = 0x80
	rtpPayload[1] = 0x78
	rtpPkt := buildIPv4UDP(net.IPv4(192, 168, 0, 100), net.IPv4(104, 29, 146, 69), 57085, 19333, rtpPayload)
	if IsDiscordDiscoveryPacket(rtpPkt) {
		t.Fatalf("RTP packet must NEVER match IsDiscordDiscoveryPacket")
	}

	// Verify Kordon probe response detection ("KOR*" SSRC) vs regular Discord response
	probeResp := make([]byte, 74)
	probeResp[0], probeResp[1], probeResp[2], probeResp[3] = 0x00, 0x02, 0x00, 0x46
	binary.BigEndian.PutUint32(probeResp[4:8], ecmpProbeSSRCMagic|0x03)
	if !IsDiscordDiscoveryResponse(probeResp, ecmpProbeSSRCMagic|0x03) {
		t.Fatalf("expected IsDiscordDiscoveryResponse=true for matching SSRC")
	}
	probeRespPkt := buildIPv4UDP(net.IPv4(104, 29, 146, 69), net.IPv4(192, 168, 0, 100), 19333, 55808, probeResp)
	if !IsKordonProbeDiscoveryResponse(probeRespPkt) {
		t.Fatalf("expected IsKordonProbeDiscoveryResponse=true for Kordon probe SSRC")
	}

	normalResp := append([]byte(nil), probeResp...)
	binary.BigEndian.PutUint32(normalResp[4:8], 5665)
	normalRespPkt := buildIPv4UDP(net.IPv4(104, 29, 146, 69), net.IPv4(192, 168, 0, 100), 19333, 55808, normalResp)
	if IsKordonProbeDiscoveryResponse(normalRespPkt) {
		t.Fatalf("normal Discord discovery response must NOT match IsKordonProbeDiscoveryResponse")
	}

	// Verify RewriteUDPSrcPort & RewriteUDPDstPort checksums byte-for-byte against real WinDivert.dll!
	if !RewriteUDPSrcPort(discPkt, 55808) {
		t.Fatalf("RewriteUDPSrcPort failed")
	}
	if got := binary.BigEndian.Uint16(discPkt[20:22]); got != 55808 {
		t.Fatalf("expected rewritten srcPort=55808, got %d", got)
	}
	if !RewriteUDPDstPort(normalRespPkt, 57085) {
		t.Fatalf("RewriteUDPDstPort failed")
	}
	if got := binary.BigEndian.Uint16(normalRespPkt[22:24]); got != 57085 {
		t.Fatalf("expected rewritten dstPort=57085, got %d", got)
	}

	if runtime.GOOS == "windows" {
		dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
		if _, err := os.Stat(dllPath); err == nil {
			for name, pkt := range map[string][]byte{"outbound_snat": discPkt, "inbound_dnat": normalRespPkt} {
				wdCopy := append([]byte(nil), pkt...)
				wdCopy[26], wdCopy[27] = 0, 0
				if err := CalcChecksumsWithDLL(dllPath, wdCopy); err != nil {
					t.Fatalf("%s WinDivertHelperCalcChecksums failed: %v", name, err)
				}
				if pkt[26] != wdCopy[26] || pkt[27] != wdCopy[27] {
					t.Fatalf("%s UDP checksum mismatch: Go=%02x%02x WinDivert=%02x%02x",
						name, pkt[26], pkt[27], wdCopy[26], wdCopy[27])
				}
			}

			// Verify inbound NAT WinDivert filter compiles cleanly for 1 and 16 mappings!
			if empty := BuildDiscordNATInboundFilter(nil); empty != "" {
				t.Fatalf("expected empty inbound filter for 0 mappings, got %q", empty)
			}
			var mappings []NATMapping
			for i := 0; i < 16; i++ {
				mappings = append(mappings, NATMapping{
					OrigSrcPort: uint16(51000 + i),
					MappedPort:  uint16(55800 + i),
					DstIP:       fmt.Sprintf("104.29.146.%d", 60+i),
					DstPort:     uint16(19300 + i),
				})
			}
			f1 := BuildDiscordNATInboundFilter(mappings[:1])
			if err := CompileFilter(dllPath, f1); err != nil {
				t.Fatalf("WinDivert rejected 1-flow inbound NAT filter:\n%s\nerr: %v", f1, err)
			}
			f16 := BuildDiscordNATInboundFilter(mappings)
			if err := CompileFilter(dllPath, f16); err != nil {
				t.Fatalf("WinDivert rejected 16-flow inbound NAT filter:\n%s\nerr: %v", f16, err)
			}

			// Verify persistent static Discord inbound NAT filter compiles cleanly in WinDivert.dll
			fStatic := BuildDiscordNATStaticInboundFilter()
			if err := CompileFilter(dllPath, fStatic); err != nil {
				t.Fatalf("WinDivert rejected static Discord inbound NAT filter:\n%s\nerr: %v", fStatic, err)
			}
			if !IsDiscordVoicePort(19333) || !IsDiscordVoicePort(50000) || IsDiscordVoicePort(443) || IsDiscordVoicePort(9042) || IsDiscordVoicePort(15042) {
				t.Fatalf("IsDiscordVoicePort classification mismatch")
			}
		}
	}
}
