package gamefilter

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	if !IsExcludedNonGameProcess("chrome.exe") || !IsExcludedNonGameProcess("qBittorrent.exe") || !IsExcludedNonGameProcess("Discord.exe") || !IsExcludedNonGameProcess("discorddevelopment.exe") || !IsExcludedNonGameProcess("discord_media.exe") {
		t.Fatalf("expected browsers/torrents/discord to be excluded from GameFilter")
	}
	if !IsDiscordProcess("discorddevelopment.exe") || !IsDiscordProcess("discord_media.exe") {
		t.Fatalf("expected IsDiscordProcess(discorddevelopment.exe and discord_media.exe)=true")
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

func TestFortniteQoSPortLightFakes(t *testing.T) {
	if FortniteQoSPort != 22222 {
		t.Fatalf("expected FortniteQoSPort=22222, got %d", FortniteQoSPort)
	}
	if QoSHandshakePacketsPerFlow != 1 || QoSFakesPerHandshakePacket != 2 {
		t.Fatalf("unexpected QoS fake parameters: pkts=%d fakes=%d", QoSHandshakePacketsPerFlow, QoSFakesPerHandshakePacket)
	}
	if got := GameHandshakePackets(FortniteQoSPort); got != QoSHandshakePacketsPerFlow {
		t.Errorf("GameHandshakePackets(%d) = %d, want %d", FortniteQoSPort, got, QoSHandshakePacketsPerFlow)
	}
	if got := GameHandshakePackets(9026); got != HandshakePacketsPerFlow {
		t.Errorf("GameHandshakePackets(9026) = %d, want %d", got, HandshakePacketsPerFlow)
	}

	// UDP :22222 QoS probing must inject lightweight fakes strictly on packet #1 only
	if got := GameHandshakeFakeCount(FortniteQoSPort, 0); got != 0 {
		t.Errorf("QoS pkt 0: got %d, want 0", got)
	}
	if got := GameHandshakeFakeCount(FortniteQoSPort, -1); got != 0 {
		t.Errorf("QoS pkt -1: got %d, want 0", got)
	}
	if got := GameHandshakeFakeCount(FortniteQoSPort, 1); got != QoSFakesPerHandshakePacket {
		t.Errorf("QoS pkt 1: got %d, want %d", got, QoSFakesPerHandshakePacket)
	}
	for pkt := 2; pkt <= CutoffAfterPackets; pkt++ {
		if got := GameHandshakeFakeCount(FortniteQoSPort, pkt); got != 0 {
			t.Errorf("QoS pkt %d: got %d, want 0 (zero serialization inflation on RTT samples)", pkt, got)
		}
	}

	// Real Fortnite AWS GameLift & Roblox match UDP ports MUST retain full 4x6 punch strength!
	for _, port := range []uint16{9026, 9095, 15032, 15063, 50500} {
		if got := GameHandshakeFakeCount(port, 0); got != 0 {
			t.Errorf("port %d pkt 0: got %d, want 0", port, got)
		}
		for pkt := 1; pkt <= HandshakePacketsPerFlow; pkt++ {
			if got := GameHandshakeFakeCount(port, pkt); got != FakesPerHandshakePacket {
				t.Errorf("port %d pkt %d: got %d, want %d", port, pkt, got, FakesPerHandshakePacket)
			}
		}
		for pkt := HandshakePacketsPerFlow + 1; pkt <= CutoffAfterPackets; pkt++ {
			if got := GameHandshakeFakeCount(port, pkt); got != 0 {
				t.Errorf("port %d pkt %d: got %d, want 0", port, pkt, got)
			}
		}
	}
}

func TestTier1GameStatelessHandshakeDetectionAndFilters(t *testing.T) {
	buildPkt := func(dstPort uint16, payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 128
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(192, 168, 0, 100).To4())
		copy(pkt[16:20], net.IPv4(52, 59, 186, 8).To4())
		binary.BigEndian.PutUint16(pkt[20:22], 54123)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(pkt[12:16], pkt[16:20], pkt[20:]))
		return pkt
	}

	// 1. RakNet OpenConnectionRequest1 (Roblox, Minecraft Bedrock including non-standard port 3478)
	rakReq := make([]byte, 64)
	rakReq[0] = 0x05
	copy(rakReq[1:17], rakNetMagic)
	rakReq[17] = 0x05
	if proto, _ := DetectGameStatelessHandshake(buildPkt(53640, rakReq), "RobloxPlayerBeta.exe"); proto != ProtoRakNet {
		t.Fatalf("expected ProtoRakNet for Roblox 0x05 magic, got %v", proto)
	}
	for _, mcPort := range []uint16{3478, 19132, 50005} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(mcPort, rakReq), "Minecraft.Windows.exe"); proto != ProtoRakNet {
			t.Fatalf("expected ProtoRakNet for Minecraft Bedrock on port %d, got %v", mcPort, proto)
		}
	}
	for _, blockedExe := range []string{"chrome.exe", "discord.exe"} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(3478, rakReq), blockedExe); proto != ProtoNone {
			t.Fatalf("expected %s excluded from RakNet on port 3478, got %v", blockedExe, proto)
		}
	}
	rakReply := make([]byte, 28)
	rakReply[0] = 0x06
	copy(rakReply[1:17], rakNetMagic)
	if !ValidateGameStatelessReply(ProtoRakNet, rakReq, rakReply) {
		t.Fatalf("expected RakNet OpenConnectionReply1 (0x06 + magic) valid")
	}
	rakBad := append([]byte(nil), rakReply...)
	rakBad[0] = 0x08
	if ValidateGameStatelessReply(ProtoRakNet, rakReq, rakBad) {
		t.Fatalf("expected non-0x06 RakNet reply rejected")
	}

	// 2. STUN Binding Request MUST be rejected by DetectGameStatelessHandshake (prevents Roblox 25-server STUN storm)
	// while ValidateGameStatelessReply(ProtoSTUN, ...) remains exact.
	stunReq := make([]byte, 20)
	stunReq[0], stunReq[1] = 0x00, 0x01
	binary.BigEndian.PutUint32(stunReq[4:8], stunMagicCookie)
	copy(stunReq[8:20], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	if proto, _ := DetectGameStatelessHandshake(buildPkt(3478, stunReq), "RobloxPlayerBeta.exe"); proto != ProtoNone {
		t.Fatalf("expected STUN :3478 rejected from Game ECMP (no STUN storm), got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(3478, stunReq), "Minecraft.Windows.exe"); proto != ProtoNone {
		t.Fatalf("expected STUN :3478 rejected for Minecraft.Windows.exe, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(19302, stunReq), "game.exe"); proto != ProtoNone {
		t.Fatalf("expected STUN :19302 rejected from Game ECMP, got %v", proto)
	}
	stunReply := make([]byte, 20)
	stunReply[0], stunReply[1] = 0x01, 0x01
	binary.BigEndian.PutUint32(stunReply[4:8], stunMagicCookie)
	copy(stunReply[8:20], stunReq[8:20])
	if !ValidateGameStatelessReply(ProtoSTUN, stunReq, stunReply) {
		t.Fatalf("expected matching STUN Binding Success Response valid")
	}
	stunMismatch := append([]byte(nil), stunReply...)
	stunMismatch[19] ^= 0xFF
	if ValidateGameStatelessReply(ProtoSTUN, stunReq, stunMismatch) {
		t.Fatalf("expected mismatched STUN transaction ID rejected")
	}

	// 3. DTLS ClientHello (cookie_len==0) accepts ONLY stateless HelloVerifyRequest (0x03), never ServerHello (0x02)
	dtlsReq := make([]byte, 72)
	dtlsReq[0], dtlsReq[1], dtlsReq[2] = 0x16, 0xFE, 0xFD
	dtlsReq[13] = 0x01 // ClientHello
	dtlsReq[59] = 0x00 // session_id len = 0
	dtlsReq[60] = 0x00 // cookie len = 0 (stateless phase!)
	if proto, _ := DetectGameStatelessHandshake(buildPkt(15000, dtlsReq), "game.exe"); proto != ProtoDTLS {
		t.Fatalf("expected ProtoDTLS for cookie_len==0 ClientHello, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(3478, dtlsReq), "Minecraft.Windows.exe"); proto != ProtoDTLS {
		t.Fatalf("expected ProtoDTLS for Bedrock NetherNet/WebRTC ClientHello on :3478, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(3478, dtlsReq), "chrome.exe"); proto != ProtoNone {
		t.Fatalf("expected chrome.exe excluded from DTLS on :3478, got %v", proto)
	}
	dtlsWithCookie := append([]byte(nil), dtlsReq...)
	dtlsWithCookie[60] = 0x08
	if proto, _ := DetectGameStatelessHandshake(buildPkt(15000, dtlsWithCookie), "game.exe"); proto != ProtoNone {
		t.Fatalf("expected DTLS ClientHello with cookie_len>0 rejected (stateful phase), got %v", proto)
	}
	dtlsHVR := make([]byte, 32)
	dtlsHVR[0], dtlsHVR[1], dtlsHVR[13] = 0x16, 0xFE, 0x03
	if !ValidateGameStatelessReply(ProtoDTLS, dtlsReq, dtlsHVR) {
		t.Fatalf("expected DTLS HelloVerifyRequest (0x03) accepted")
	}
	dtlsSH := append([]byte(nil), dtlsHVR...)
	dtlsSH[13] = 0x02 // stateful ServerHello
	if ValidateGameStatelessReply(ProtoDTLS, dtlsReq, dtlsSH) {
		t.Fatalf("expected stateful DTLS ServerHello (0x02) strictly rejected")
	}

	// 4. Unreal Engine StatelessConnectHandlerComponent (Fortnite allowed; QoS :22222, Valorant, Chrome, unknown games rejected)
	uePayload := bytes.Repeat([]byte{0x41}, 32)
	if proto, _ := DetectGameStatelessHandshake(buildPkt(9026, uePayload), "FortniteClient-Win64-Shipping.exe"); proto != ProtoUnreal {
		t.Fatalf("expected ProtoUnreal for Fortnite match port, got %v", proto)
	}
	if !ValidateGameStatelessReply(ProtoUnreal, uePayload, bytes.Repeat([]byte{0x42}, 48)) {
		t.Fatalf("expected 48-byte Unreal challenge reply valid")
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(FortniteQoSPort, uePayload), "FortniteClient-Win64-Shipping.exe"); proto != ProtoNone {
		t.Fatalf("Fortnite QoS :22222 must never trigger ECMP probe, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(9026, uePayload), "valorant-win64-shipping.exe"); proto != ProtoNone {
		t.Fatalf("Riot Valorant must be strictly excluded from Game ECMP, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(9026, uePayload), "chrome.exe"); proto != ProtoNone {
		t.Fatalf("chrome.exe must be excluded from Game ECMP, got %v", proto)
	}
	if proto, _ := DetectGameStatelessHandshake(buildPkt(9026, uePayload), "unknown_stateful_game.exe"); proto != ProtoNone {
		t.Fatalf("unknown non-stateless game must NOT trigger Packet #1 cloning, got %v", proto)
	}

	// 4b. DetectActiveMatchQoSHandshake matches Fortnite :22222 ONLY (never other ports or non-Unreal exes)
	qosPayload := bytes.Repeat([]byte{0x55}, 16)
	if proto, _ := DetectActiveMatchQoSHandshake(buildPkt(FortniteQoSPort, qosPayload), "FortniteClient-Win64-Shipping.exe"); proto != ProtoUnreal {
		t.Fatalf("expected ProtoUnreal for in-match Fortnite :22222 QoS probe, got %v", proto)
	}
	if !ValidateGameStatelessReply(ProtoUnreal, qosPayload, bytes.Repeat([]byte{0x66}, 12)) {
		t.Fatalf("expected 12-byte Unreal UDPQoS reply accepted")
	}
	if proto, _ := DetectActiveMatchQoSHandshake(buildPkt(9026, qosPayload), "FortniteClient-Win64-Shipping.exe"); proto != ProtoNone {
		t.Fatalf("non-22222 port must not match DetectActiveMatchQoSHandshake, got %v", proto)
	}
	if proto, _ := DetectActiveMatchQoSHandshake(buildPkt(FortniteQoSPort, qosPayload), "chrome.exe"); proto != ProtoNone {
		t.Fatalf("non-Unreal exe must not match DetectActiveMatchQoSHandshake, got %v", proto)
	}
	if proto, _ := DetectActiveMatchQoSHandshake(buildPkt(FortniteQoSPort, qosPayload), "unknown_game.exe"); proto != ProtoNone {
		t.Fatalf("unknown exe must not match DetectActiveMatchQoSHandshake, got %v", proto)
	}

	// 4c. IsInboundQUICLongHeader detects QUIC v1 Long Headers (1200B & 40B) while sparing RTP/DTLS/Discovery
	for _, firstByte := range []byte{0xC0, 0xC5, 0xC8, 0xCF} {
		for _, sz := range []int{40, 1200} {
			q := make([]byte, sz)
			q[0], q[1], q[2], q[3], q[4] = firstByte, 0x00, 0x00, 0x00, 0x01
			if !IsInboundQUICLongHeader(buildPkt(19330, q)) {
				t.Fatalf("expected IsInboundQUICLongHeader=true for firstByte=0x%02x len=%d", firstByte, sz)
			}
		}
	}
	for name, payload := range map[string][]byte{
		"rtp_v2":    append([]byte{0x80, 0x78, 0x00, 0x01, 0x00, 0x01}, make([]byte, 68)...),
		"rtcp_sr":   append([]byte{0x80, 0xC8, 0x00, 0x06, 0x00, 0x01}, make([]byte, 28)...),
		"dtls":      append([]byte{0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00}, make([]byte, 40)...),
		"discovery": BuildDiscordDiscoveryRequest(0x4B4F5201),
		"quic_badv": {0xC0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00},
	} {
		if IsInboundQUICLongHeader(buildPkt(19330, payload)) {
			t.Fatalf("IsInboundQUICLongHeader falsely matched %s", name)
		}
	}

	// 5. Static ECMP inbound filters (Discord-only, Games-only, Both) must compile cleanly in WinDivert.dll
	if runtime.GOOS == "windows" {
		dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
		if _, err := os.Stat(dllPath); err == nil {
			cases := []Options{
				{IncludeDiscordVoice: true, DiscordECMPPinning: true},
				{IncludeGames: true, GameECMPPinning: true},
				{IncludeGames: true, IncludeDiscordVoice: true, DiscordECMPPinning: true, GameECMPPinning: true},
			}
			for _, opts := range cases {
				f := BuildStaticECMPInboundFilter(opts)
				if f == "" {
					t.Fatalf("expected non-empty static filter for opts=%+v", opts)
				}
				if err := CompileFilter(dllPath, f); err != nil {
					t.Fatalf("WinDivert rejected BuildStaticECMPInboundFilter(%+v):\n%s\nerr: %v", opts, f, err)
				}
			}
			if empty := BuildStaticECMPInboundFilter(Options{}); empty != "" {
				t.Fatalf("expected empty static filter when ECMP disabled, got %q", empty)
			}
		}
	}
}

func TestRakNetUnconnectedPingPongAndProbeReplyFilter(t *testing.T) {
	ping := BuildRakNetUnconnectedPing(7, 3)
	if len(ping) != 33 || ping[0] != 0x01 {
		t.Fatalf("expected 33-byte 0x01 ping, got len=%d first=0x%02x", len(ping), ping[0])
	}
	if !bytes.Equal(ping[9:25], rakNetMagic) {
		t.Fatalf("missing RakNet magic in ping bytes [9:25]")
	}
	gotTS := binary.BigEndian.Uint64(ping[1:9])
	wantTS := rakNetProbeMagic | (uint64(7) << 8) | 3
	if gotTS != wantTS {
		t.Fatalf("unexpected ping timestamp: got %016x want %016x", gotTS, wantTS)
	}
	if gotGUID := binary.BigEndian.Uint64(ping[25:33]); gotGUID != (rakNetProbeMagic | 7) {
		t.Fatalf("unexpected ping client GUID: got %016x", gotGUID)
	}

	buildPong := func(ts uint64, magic []byte) []byte {
		p := make([]byte, 40)
		p[0] = 0x1C
		binary.BigEndian.PutUint64(p[1:9], ts)
		binary.BigEndian.PutUint64(p[9:17], 0x1122334455667788)
		copy(p[17:33], magic)
		return p
	}
	validPong := buildPong(wantTS, rakNetMagic)
	if idx, ok := ParseRakNetUnconnectedPong(validPong, 7); !ok || idx != 3 {
		t.Fatalf("expected valid pong (idx=3), got idx=%d ok=%v", idx, ok)
	}
	if _, ok := ParseRakNetUnconnectedPong(validPong, 8); ok {
		t.Fatalf("expected wrong slot rejected")
	}
	if _, ok := ParseRakNetUnconnectedPong(buildPong(0x123456789ABCDEF0, rakNetMagic), 7); ok {
		t.Fatalf("expected non-KORN timestamp rejected")
	}
	badMagic := append([]byte(nil), rakNetMagic...)
	badMagic[15] ^= 0xFF
	if _, ok := ParseRakNetUnconnectedPong(buildPong(wantTS, badMagic), 7); ok {
		t.Fatalf("expected wrong RakNet magic rejected")
	}

	wrapIPv4UDP := func(payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(40, 223, 15, 108).To4())
		copy(pkt[16:20], net.IPv4(192, 168, 0, 100).To4())
		binary.BigEndian.PutUint16(pkt[20:22], 3478)
		binary.BigEndian.PutUint16(pkt[22:24], 43010)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		return pkt
	}
	if !IsKordonRakNetProbeReply(wrapIPv4UDP(validPong)) {
		t.Fatalf("expected Kordon KORN 0x1C pong matched by IsKordonRakNetProbeReply")
	}
	normalPong := buildPong(0x00000192AABBCCDD, rakNetMagic)
	if IsKordonRakNetProbeReply(wrapIPv4UDP(normalPong)) {
		t.Fatalf("normal client RakNet 0x1C pong must NOT be dropped")
	}
	ocrReply := make([]byte, 36)
	ocrReply[0] = 0x06
	copy(ocrReply[1:17], rakNetMagic)
	if IsKordonRakNetProbeReply(wrapIPv4UDP(ocrReply)) {
		t.Fatalf("RakNet 0x06 OpenConnectionReply1 must NOT be dropped")
	}
}

func TestSTUNQoSFakesAndDetectRobloxRnaHandshake(t *testing.T) {
	if got := GameHandshakePackets(STUNQoSPort); got != 1 {
		t.Fatalf("expected GameHandshakePackets(STUNQoSPort)=1, got %d", got)
	}
	if got := GameHandshakeFakeCount(STUNQoSPort, 1); got != 2 {
		t.Fatalf("expected GameHandshakeFakeCount(STUNQoSPort, 1)=2, got %d", got)
	}
	if got := GameHandshakeFakeCount(STUNQoSPort, 2); got != 0 {
		t.Fatalf("expected GameHandshakeFakeCount(STUNQoSPort, 2)=0, got %d", got)
	}
	if ProtoRobloxRna.String() != "Roblox-Rna" {
		t.Fatalf("unexpected ProtoRobloxRna.String(): %q", ProtoRobloxRna.String())
	}

	buildUDPPkt := func(dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
		udpLen := 8 + len(payload)
		totLen := 20 + udpLen
		pkt := make([]byte, totLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], []byte{192, 168, 0, 10})
		copy(pkt[16:20], dstIP[:])
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
		copy(pkt[28:], payload)
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(pkt[12:16], pkt[16:20], pkt[20:]))
		return pkt
	}

	rnaPayload := make([]byte, 1200)
	rnaPayload[0] = 0xC3 // QUIC-like long header
	rnaPayload[1] = 0xDE
	rnaPayload[2] = 0xAD

	pkt := buildUDPPkt([4]byte{128, 116, 5, 33}, 55891, 53132, rnaPayload)
	proto, gotPayload := DetectRobloxRnaHandshake(pkt, "RobloxPlayerBeta.exe")
	if proto != ProtoRobloxRna || len(gotPayload) != len(rnaPayload) {
		t.Fatalf("expected ProtoRobloxRna (%dB), got proto=%v len=%d", len(rnaPayload), proto, len(gotPayload))
	}
	if p2, _ := DetectRobloxRnaHandshake(pkt, "windows10universal.exe"); p2 != ProtoRobloxRna {
		t.Fatalf("expected UWP Roblox to match ProtoRobloxRna, got %v", p2)
	}

	// Rejections: STUN :3478, port < 49152, non-128.116/16 IP, non-Roblox exe, legacy RakNet
	if p, _ := DetectRobloxRnaHandshake(buildUDPPkt([4]byte{128, 116, 5, 33}, 55891, STUNQoSPort, rnaPayload), "RobloxPlayerBeta.exe"); p != ProtoNone {
		t.Fatalf("STUN :3478 must not match ProtoRobloxRna, got %v", p)
	}
	if p, _ := DetectRobloxRnaHandshake(buildUDPPkt([4]byte{128, 116, 5, 33}, 55891, 49151, rnaPayload), "RobloxPlayerBeta.exe"); p != ProtoNone {
		t.Fatalf("dstPort < 49152 must not match ProtoRobloxRna, got %v", p)
	}
	if p, _ := DetectRobloxRnaHandshake(buildUDPPkt([4]byte{18, 156, 241, 26}, 55891, 53132, rnaPayload), "RobloxPlayerBeta.exe"); p != ProtoNone {
		t.Fatalf("non-128.116/16 IP must not match ProtoRobloxRna, got %v", p)
	}
	for _, exe := range []string{"chrome.exe", "FortniteClient-Win64-Shipping.exe", ""} {
		if p, _ := DetectRobloxRnaHandshake(pkt, exe); p != ProtoNone {
			t.Fatalf("non-Roblox exe %q must not match ProtoRobloxRna, got %v", exe, p)
		}
	}
	rakPayload := append([]byte{0x05}, rakNetMagic...)
	rakPayload = append(rakPayload, 0x06, 0x00, 0x00)
	if p, _ := DetectRobloxRnaHandshake(buildUDPPkt([4]byte{128, 116, 5, 33}, 55891, 53132, rakPayload), "RobloxPlayerBeta.exe"); p != ProtoNone {
		t.Fatalf("legacy RakNet packet must not match ProtoRobloxRna, got %v", p)
	}
}

func TestSourceGetChallengeExpandedUnrealAndRegionalQoSPorts(t *testing.T) {
	buildPkt := func(dstPort uint16, payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 128
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(192, 168, 0, 10).To4())
		copy(pkt[16:20], net.IPv4(185, 25, 180, 12).To4())
		binary.BigEndian.PutUint16(pkt[20:22], 54500)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(pkt[12:16], pkt[16:20], pkt[20:]))
		return pkt
	}

	// 1. Source / GoldSrc / Quake3 stateless getchallenge detection & reply validation
	if ProtoSource.String() != "Source" {
		t.Fatalf("expected ProtoSource.String() == \"Source\", got %q", ProtoSource.String())
	}
	srcReq := []byte{0xFF, 0xFF, 0xFF, 0xFF, 'q', 0x01, 0x02, 0x03, 0x04}
	goldSrcReq := append([]byte{0xFF, 0xFF, 0xFF, 0xFF}, []byte("getchallenge steam\n")...)
	q3Req := append([]byte{0xFF, 0xFF, 0xFF, 0xFF}, []byte("getchallenge")...)
	for name, req := range map[string][]byte{"source_q": srcReq, "goldsrc": goldSrcReq, "quake3": q3Req} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(27015, req), "hl2.exe"); proto != ProtoSource {
			t.Fatalf("%s: expected ProtoSource, got %v", name, proto)
		}
	}
	// Reject A2S_INFO ('T'), A2S_PLAYER ('U'), A2S_RULES ('V'), stateful connect ('k' / "connect"), and Valve SDR exes
	for name, req := range map[string][]byte{
		"a2s_info":   append([]byte{0xFF, 0xFF, 0xFF, 0xFF, 'T'}, []byte("Source Engine Query\x00")...),
		"a2s_player": {0xFF, 0xFF, 0xFF, 0xFF, 'U', 0xFF, 0xFF, 0xFF, 0xFF},
		"a2s_rules":  {0xFF, 0xFF, 0xFF, 0xFF, 'V', 0xFF, 0xFF, 0xFF, 0xFF},
		"connect_k":  append([]byte{0xFF, 0xFF, 0xFF, 0xFF, 'k'}, bytes.Repeat([]byte{0x01}, 16)...),
		"connect_str": append([]byte{0xFF, 0xFF, 0xFF, 0xFF}, []byte("connect \"\\proto\\68\"")...),
	} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(27015, req), "hl2.exe"); proto != ProtoNone {
			t.Fatalf("%s: must be rejected (ProtoNone), got %v", name, proto)
		}
	}
	for _, excl := range []string{"cs2.exe", "dota2.exe"} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(27015, srcReq), excl); proto != ProtoNone {
			t.Fatalf("%s must remain excluded from Source ECMP, got %v", excl, proto)
		}
	}
	// Validate Source/Quake3 challenge replies strictly
	srcRsp := []byte{0xFF, 0xFF, 0xFF, 0xFF, 'A', 0x11, 0x22, 0x33, 0x44}
	q3Rsp := append([]byte{0xFF, 0xFF, 0xFF, 0xFF}, []byte("challengeResponse 123456")...)
	if !ValidateGameStatelessReply(ProtoSource, srcReq, srcRsp) {
		t.Fatalf("expected Source 'A' challenge reply valid")
	}
	if !ValidateGameStatelessReply(ProtoSource, q3Req, q3Rsp) {
		t.Fatalf("expected Quake3 challengeResponse reply valid")
	}
	if ValidateGameStatelessReply(ProtoSource, srcReq, []byte{0xFF, 0xFF, 0xFF, 0xFF, 'B', 0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("expected non-challenge 'B' reply rejected")
	}

	// 2. Expanded Unreal Engine 4/5 executables + -WinGDK-Shipping.exe suffix
	for _, ue := range []string{
		"sotgame.exe",
		"squadgame.exe",
		"pioneergame.exe",
		"borderlands3.exe",
		"wonderlands.exe",
		"Palworld-WinGDK-Shipping.exe",
	} {
		if !IsUnrealGameExe(ue) {
			t.Fatalf("expected IsUnrealGameExe(%q)=true", ue)
		}
	}
	for _, bad := range []string{"valorant-win64-shipping.exe", "chrome.exe", "cs2.exe"} {
		if IsUnrealGameExe(bad) {
			t.Fatalf("expected IsUnrealGameExe(%q)=false", bad)
		}
	}

	// 3. Regional QoS lightweight fake profiles (:22222, :3478, :3479, :19302, :5055, :5056)
	for _, port := range []uint16{22222, 3478, 3479, 19302, 5055, 5056} {
		if !IsRegionalQoSPort(port) {
			t.Fatalf("expected IsRegionalQoSPort(%d)=true", port)
		}
		if got := GameHandshakePackets(port); got != 1 {
			t.Fatalf("GameHandshakePackets(%d)=%d, want 1", port, got)
		}
		if got := GameHandshakeFakeCount(port, 1); got != 2 {
			t.Fatalf("GameHandshakeFakeCount(%d, 1)=%d, want 2", port, got)
		}
		if got := GameHandshakeFakeCount(port, 2); got != 0 {
			t.Fatalf("GameHandshakeFakeCount(%d, 2)=%d, want 0", port, got)
		}
	}
	for _, port := range []uint16{PhotonMasterPort, PhotonGamePingPort} {
		if proto, _ := DetectGameStatelessHandshake(buildPkt(port, bytes.Repeat([]byte{0x41}, 32)), "sotgame.exe"); proto != ProtoNone {
			t.Fatalf("Photon QoS port %d must be skipped by DetectGameStatelessHandshake, got %v", port, proto)
		}
	}
}

func TestSetIPv4DSCPPreservesECNAndMatchesWinDivertChecksums(t *testing.T) {
	pkt := make([]byte, 20+8+16)
	pkt[0] = 0x45
	pkt[1] = 0x03 // ECN = CE (bits 1..0) must be preserved
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 128
	pkt[9] = 17
	copy(pkt[12:16], net.IPv4(192, 168, 0, 100).To4())
	copy(pkt[16:20], net.IPv4(162, 159, 207, 0).To4())
	binary.BigEndian.PutUint16(pkt[20:22], 54100)
	binary.BigEndian.PutUint16(pkt[22:24], 3478)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+16))
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
	origUDPCS := udpChecksum(pkt[12:16], pkt[16:20], pkt[20:])
	binary.BigEndian.PutUint16(pkt[26:28], origUDPCS)

	for _, tc := range []struct {
		dscp    uint8
		wantTOS uint8
	}{
		{DSCPGameCS4, 0x83}, // (32<<2) | 0x03
		{DSCPVoiceEF, 0xBB}, // (46<<2) | 0x03
	} {
		if !SetIPv4DSCP(pkt, tc.dscp) {
			t.Fatalf("SetIPv4DSCP(%d) returned false", tc.dscp)
		}
		if pkt[1] != tc.wantTOS {
			t.Fatalf("DSCP %d: got TOS=0x%02x want 0x%02x", tc.dscp, pkt[1], tc.wantTOS)
		}
		if got, ok := GetIPv4DSCP(pkt); !ok || got != tc.dscp {
			t.Fatalf("GetIPv4DSCP: got=%d ok=%v want=%d", got, ok, tc.dscp)
		}
		if gotUDPCS := binary.BigEndian.Uint16(pkt[26:28]); gotUDPCS != origUDPCS {
			t.Fatalf("SetIPv4DSCP must not alter UDP checksum: got=0x%04x want=0x%04x", gotUDPCS, origUDPCS)
		}
		if runtime.GOOS == "windows" {
			dllPath := filepath.Join("..", "..", "engine", "bin", "WinDivert.dll")
			if _, err := os.Stat(dllPath); err == nil {
				wdCopy := append([]byte(nil), pkt...)
				wdCopy[10], wdCopy[11] = 0, 0
				if err := CalcChecksumsWithDLL(dllPath, wdCopy); err != nil {
					t.Fatalf("WinDivertHelperCalcChecksums failed: %v", err)
				}
				if pkt[10] != wdCopy[10] || pkt[11] != wdCopy[11] {
					t.Fatalf("DSCP %d IPv4 checksum mismatch: Go=%02x%02x WinDivert=%02x%02x",
						tc.dscp, pkt[10], pkt[11], wdCopy[10], wdCopy[11])
				}
			}
		}
	}

	if SetIPv4DSCP([]byte{0x60, 0x00}, DSCPVoiceEF) {
		t.Fatalf("non-IPv4/short packet must return false")
	}
}

func TestEvaluateDSCPProbeVerdicts(t *testing.T) {
	cases := []struct {
		name      string
		base      dscpProbeStats
		cs4       dscpProbeStats
		ef        dscpProbeStats
		wantVoice uint8
		wantGame  uint8
		wantStat  string
	}{
		{"all_ok", dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 3, 32}, dscpProbeStats{3, 3, 35}, DSCPVoiceEF, DSCPGameCS4, "ok"},
		{"ef_dropped_degrades_to_cs4", dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 3, 31}, dscpProbeStats{3, 0, 0}, DSCPDefault, DSCPDefault, "degraded_ef"},
		{"ef_latency_spike_degrades_to_cs4", dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 3, 34}, dscpProbeStats{3, 3, 120}, DSCPDefault, DSCPDefault, "degraded_ef"},
		{"cs4_dropped_keeps_ef", dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 1, 30}, dscpProbeStats{3, 3, 32}, DSCPVoiceEF, DSCPDefault, "degraded_cs4"},
		{"both_dropped_blocked", dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 0, 0}, dscpProbeStats{3, 1, 30}, DSCPDefault, DSCPDefault, "blocked"},
		{"both_slow_blocked", dscpProbeStats{3, 3, 50}, dscpProbeStats{3, 3, 130}, dscpProbeStats{3, 3, 140}, DSCPDefault, DSCPDefault, "blocked"},
		{"base_failed_unverified", dscpProbeStats{3, 1, 30}, dscpProbeStats{3, 3, 30}, dscpProbeStats{3, 3, 30}, DSCPDefault, DSCPDefault, "unverified"},
		{"lossy_2_of_3_base_unverified", dscpProbeStats{3, 2, 100}, dscpProbeStats{3, 2, 102}, dscpProbeStats{3, 2, 92}, DSCPDefault, DSCPDefault, "unverified"},
		{"ef_single_drop_disables_dscp", dscpProbeStats{3, 3, 25}, dscpProbeStats{3, 3, 25}, dscpProbeStats{3, 2, 26}, DSCPDefault, DSCPDefault, "degraded_ef"},
		{"cs4_single_drop_keeps_ef_only", dscpProbeStats{3, 3, 25}, dscpProbeStats{3, 2, 25}, dscpProbeStats{3, 3, 26}, DSCPVoiceEF, DSCPDefault, "degraded_cs4"},
	}
	for _, tc := range cases {
		got := evaluateDSCPProbe(tc.base, tc.cs4, tc.ef)
		if got.voiceDSCP != tc.wantVoice || got.gameDSCP != tc.wantGame || got.status != tc.wantStat {
			t.Errorf("%s: got %+v, want voice=%d game=%d status=%q", tc.name, got, tc.wantVoice, tc.wantGame, tc.wantStat)
		}
	}
}

func TestClassifyDiscordUDPFlowDoesNotHijackRobloxPort50029(t *testing.T) {
	cases := []struct {
		exe     string
		port    uint16
		include bool
		want    bool
	}{
		{"robloxplayerbeta.exe", 50029, true, false},
		{"fortniteclient-win64-shipping.exe", 50050, true, false},
		{"chrome.exe", 50010, true, false},
		{"discord.exe", 50029, true, true},
		{"discorddevelopment.exe", 19304, true, true},
		{"discord_media.exe", 19327, true, true},
		{"discord_media.exe", 19327, false, true},
		{"discord.exe", 19304, false, true},
		{"", 50029, true, true},
		{"", 50029, false, false},
		{"", 53132, true, false},
	}
	for _, tc := range cases {
		if got := ClassifyDiscordUDPFlow(tc.exe, tc.port, tc.include); got != tc.want {
			t.Errorf("ClassifyDiscordUDPFlow(%q, %d, %v) = %v, want %v", tc.exe, tc.port, tc.include, got, tc.want)
		}
	}
}

func TestIsOwnDiscordProbePacketAndExclusions(t *testing.T) {
	wrapUDP := func(payload []byte) []byte {
		pkt := make([]byte, 28+len(payload))
		pkt[0] = 0x45
		pkt[2] = byte(len(pkt) >> 8)
		pkt[3] = byte(len(pkt))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], []byte{192, 168, 0, 100})
		copy(pkt[16:20], []byte{104, 29, 136, 193})
		pkt[20], pkt[21] = 0xD0, 0x00
		pkt[22], pkt[23] = 0x4B, 0x65 // 19301
		udpLen := 8 + len(payload)
		pkt[24] = byte(udpLen >> 8)
		pkt[25] = byte(udpLen)
		copy(pkt[28:], payload)
		return pkt
	}

	own := wrapUDP(BuildDiscordDiscoveryRequest(ecmpProbeSSRCMagic | 0x42))
	if !IsOwnDiscordProbePacket(own) {
		t.Fatalf("expected Kordon KOR\\0 discovery packet to be recognized as own probe")
	}
	client := wrapUDP(BuildDiscordDiscoveryRequest(0x00001234))
	if IsOwnDiscordProbePacket(client) {
		t.Fatalf("expected regular Discord discovery packet NOT to match own probe magic")
	}

	for _, exe := range []string{"rf-vpn-runner.exe", "tslgame_be.exe", "zksvc.exe", "beservice.exe", "ambi.exe"} {
		if !IsExcludedNonGameProcess(exe) {
			t.Errorf("expected %q to be excluded in GameFilter", exe)
		}
	}
	if IsExcludedNonGameProcess("tslgame.exe") {
		t.Fatalf("tslgame.exe must NOT be excluded from GameFilter")
	}
}

func TestBuildFiltersWithBoundIfIndexCompile(t *testing.T) {
	opts := Options{
		IncludeGames:        true,
		IncludeDiscordVoice: true,
		DiscordECMPPinning:  true,
		GameECMPPinning:     true,
		BoundIfIndex:        3,
	}
	outFilter := BuildFilterWithOptions(nil, opts)
	if !strings.Contains(outFilter, "ifIdx == 3 and ") {
		t.Fatalf("expected outbound filter to contain ifIdx == 3: %s", outFilter)
	}
	inFilter := BuildStaticECMPInboundFilter(opts)
	if !strings.Contains(inFilter, "ifIdx == 3 and ") {
		t.Fatalf("expected inbound filter to contain ifIdx == 3: %s", inFilter)
	}
	dllPath := `..\..\engine\bin\WinDivert.dll`
	if _, err := os.Stat(dllPath); err == nil {
		if err := CompileFilter(dllPath, outFilter); err != nil {
			t.Fatalf("WinDivert rejected outbound ifIdx filter %q: %v", outFilter, err)
		}
		if err := CompileFilter(dllPath, inFilter); err != nil {
			t.Fatalf("WinDivert rejected inbound ifIdx filter %q: %v", inFilter, err)
		}
	}
}

func TestNormalizeFragmentedRakNetOCR1(t *testing.T) {
	buildFrag := func(ipTotal, origUDPLen int, fragField uint16, ipID uint16, payloadPrefix []byte) []byte {
		pkt := make([]byte, ipTotal)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(ipTotal))
		binary.BigEndian.PutUint16(pkt[4:6], ipID)
		binary.BigEndian.PutUint16(pkt[6:8], fragField)
		pkt[8] = 128
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(192, 168, 0, 100).To4())
		copy(pkt[16:20], net.IPv4(40, 223, 15, 108).To4())
		binary.BigEndian.PutUint16(pkt[20:22], 56642)
		binary.BigEndian.PutUint16(pkt[22:24], 3478)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(origUDPLen))
		copy(pkt[28:], payloadPrefix)
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		return pkt
	}

	ocrPrefix := make([]byte, 18)
	ocrPrefix[0] = 0x05
	copy(ocrPrefix[1:17], rakNetMagic)
	ocrPrefix[17] = 11

	// Fragment 1 of a 1492B UDP payload (ipTotal=1500, MF=1, offset=0, origUDPLen=1500)
	frag1 := buildFrag(1500, 1500, 0x2000, 0x1234, ocrPrefix)
	if _, _, _, _, _, ok := ParseIPv4UDP(frag1); ok {
		t.Fatalf("ParseIPv4UDP must remain strict and reject fragmented IPv4 packets")
	}
	norm, ok := NormalizeFragmentedRakNetOCR1(frag1, 0x5555)
	if !ok {
		t.Fatalf("expected NormalizeFragmentedRakNetOCR1 to accept valid RakNet OCR1 first fragment")
	}
	if len(norm) != 1492 {
		t.Fatalf("expected normalized len=1492 (20+8+1464), got %d", len(norm))
	}
	if fragOff := binary.BigEndian.Uint16(norm[6:8]); fragOff != 0 {
		t.Fatalf("expected fragOff=0, got 0x%04x", fragOff)
	}
	if gotID := binary.BigEndian.Uint16(norm[4:6]); gotID != 0x5555 {
		t.Fatalf("expected ipID=0x5555, got 0x%04x", gotID)
	}
	srcIP, dstIP, srcPort, dstPort, _, parsedOK := ParseIPv4UDP(norm)
	if !parsedOK {
		t.Fatalf("normalized packet failed ParseIPv4UDP")
	}
	if !srcIP.Equal(net.IPv4(192, 168, 0, 100)) || !dstIP.Equal(net.IPv4(40, 223, 15, 108)) || srcPort != 56642 || dstPort != 3478 {
		t.Fatalf("normalized 5-tuple mismatch: %s:%d -> %s:%d", srcIP, srcPort, dstIP, dstPort)
	}
	if proto, payload := DetectGameStatelessHandshake(norm, "Minecraft.Windows.exe"); proto != ProtoRakNet || len(payload) != 1464 {
		t.Fatalf("expected ProtoRakNet with 1464B payload, got proto=%v len=%d", proto, len(payload))
	}

	// Verify pure-Go IPv4 & UDP checksums match WinDivertHelperCalcChecksums when DLL is present.
	origIPCS := binary.BigEndian.Uint16(norm[10:12])
	origUDPCS := binary.BigEndian.Uint16(norm[26:28])
	if wantIPCS := ipv4Checksum(withZeroedField(norm[:20], 10)); origIPCS != wantIPCS {
		t.Fatalf("IPv4 checksum mismatch: got 0x%04x want 0x%04x", origIPCS, wantIPCS)
	}
	if wantUDPCS := udpChecksum(norm[12:16], norm[16:20], withZeroedField(norm[20:], 6)); origUDPCS != wantUDPCS {
		t.Fatalf("UDP checksum mismatch: got 0x%04x want 0x%04x", origUDPCS, wantUDPCS)
	}
	dllPath := `..\..\engine\bin\WinDivert.dll`
	if _, err := os.Stat(dllPath); err == nil {
		wdCopy := append([]byte(nil), norm...)
		if err := CalcChecksumsWithDLL(dllPath, wdCopy); err != nil {
			t.Fatalf("CalcChecksumsWithDLL failed: %v", err)
		}
		if !bytes.Equal(wdCopy, norm) {
			t.Fatalf("normalized checksums differ from WinDivertHelperCalcChecksums: ip=0x%04x/0x%04x udp=0x%04x/0x%04x",
				origIPCS, binary.BigEndian.Uint16(wdCopy[10:12]),
				origUDPCS, binary.BigEndian.Uint16(wdCopy[26:28]))
		}
	}

	// Smaller-MTU Fragment 1 (ipTotal=1400, availPayload=1372 < 1464)
	smallFrag := buildFrag(1400, 1500, 0x2000, 0x1235, ocrPrefix)
	smallNorm, ok := NormalizeFragmentedRakNetOCR1(smallFrag, 0x5556)
	if !ok || len(smallNorm) != 1400 {
		t.Fatalf("expected small normalized len=1400, got ok=%v len=%d", ok, len(smallNorm))
	}
	if _, _, _, _, _, parsedOK := ParseIPv4UDP(smallNorm); !parsedOK {
		t.Fatalf("small normalized packet failed ParseIPv4UDP")
	}

	// Negative cases: Fragment 2, middle fragment, unfragmented 0x05, non-RakNet payload, truncated fragment
	badMagic := append([]byte(nil), ocrPrefix...)
	badMagic[0] = 0x84
	cases := []struct {
		name string
		pkt  []byte
	}{
		{"frag2", buildFrag(64, 1500, 185, 0x1234, ocrPrefix)},
		{"middle_frag", buildFrag(1500, 1500, 0x2000|185, 0x1234, ocrPrefix)},
		{"unfragmented", buildFrag(1500, 1480, 0x0000, 0x1234, ocrPrefix)},
		{"non_raknet", buildFrag(1500, 1500, 0x2000, 0x1234, badMagic)},
		{"truncated", buildFrag(45, 1500, 0x2000, 0x1234, ocrPrefix[:17])},
	}
	for _, tc := range cases {
		if _, ok := NormalizeFragmentedRakNetOCR1(tc.pkt, 0x5557); ok {
			t.Errorf("case %s: expected ok=false, got ok=true", tc.name)
		}
	}
}

func withZeroedField(buf []byte, off int) []byte {
	cp := append([]byte(nil), buf...)
	cp[off], cp[off+1] = 0, 0
	return cp
}

func TestIsRakNetUnconnectedPing(t *testing.T) {
	buildPkt := func(fragField uint16, payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[6:8], fragField)
		pkt[8] = 128
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(192, 168, 0, 100).To4())
		copy(pkt[16:20], net.IPv4(40, 223, 15, 108).To4())
		binary.BigEndian.PutUint16(pkt[20:22], 56642)
		binary.BigEndian.PutUint16(pkt[22:24], 3478)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		return pkt
	}

	ping01 := BuildRakNetUnconnectedPing(1, 0)
	if !IsRakNetUnconnectedPing(buildPkt(0, ping01)) {
		t.Fatalf("expected RakNet 0x01 ping recognized")
	}
	ping02 := append([]byte(nil), ping01...)
	ping02[0] = 0x02
	if !IsRakNetUnconnectedPing(buildPkt(0, ping02)) {
		t.Fatalf("expected RakNet 0x02 ping recognized")
	}

	ocr1 := make([]byte, 33)
	ocr1[0] = 0x05
	copy(ocr1[1:17], rakNetMagic)
	pong := make([]byte, 33)
	pong[0] = 0x1C
	copy(pong[17:33], rakNetMagic)
	wrongMagic := append([]byte(nil), ping01...)
	wrongMagic[12] ^= 0xFF

	cases := []struct {
		name string
		pkt  []byte
	}{
		{"ocr1", buildPkt(0, ocr1)},
		{"pong", buildPkt(0, pong)},
		{"wrong_magic", buildPkt(0, wrongMagic)},
		{"truncated", buildPkt(0, ping01[:24])},
		{"fragmented", buildPkt(0x2000, ping01)},
	}
	for _, tc := range cases {
		if IsRakNetUnconnectedPing(tc.pkt) {
			t.Errorf("case %s: expected false, got true", tc.name)
		}
	}
}
