package gamefilter

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

const (
	// MaxDynamicExcludedFlows caps the number of active established game 5-tuple UDP flows
	// excluded directly in the Windows kernel filter (24 handles 6 simultaneous multi-socket matches!).
	MaxDynamicExcludedFlows = 24

	// HandshakePacketsPerFlow is the number of initial outgoing UDP packets on each brand-new
	// (srcPort, dstIP, dstPort) 5-tuple that receive ACTIVE_GAME_UDP desync bursts.
	HandshakePacketsPerFlow = 4

	// FakesPerHandshakePacket matches winws2's proven repeats=6 punch strength against RF TSPU
	// on Fortnite/AWS UDP match servers.
	FakesPerHandshakePacket = 6

	// CutoffAfterPackets is the outgoing packet count on a single 5-tuple before Kordon concludes
	// the match stream is genuinely live (~0.3s at 60pps, never triggered by 3-packet lobby pings!)
	// and excludes that exact 5-tuple right in the Windows kernel (+0.0ms ping, 0% loss!).
	CutoffAfterPackets = 20

	// FortniteQoSPort is Epic Games / Fortnite's UDP region QoS ping reflector port.
	// Parallel QoS probing across EU regions (DE/FR/GB) is sensitive to serialization jitter from
	// 6x1250B fakes on packets #1..#4 (+4..+12ms), so UDP :22222 gets a lightweight burst on pkt #1 only.
	FortniteQoSPort uint16 = 22222

	// STUNQoSPort is the standard STUN/TURN PoP latency probe port (used e.g. by Roblox's
	// 27-PoP region sweeps). Lightweight packet #1 fakes avoid +10..+15ms fake-burst inflation
	// so Roblox picks the genuinely closest EU datacenter (Frankfurt/Amsterdam).
	STUNQoSPort uint16 = 3478

	// Additional regional latency/matchmaking QoS probe ports (alt STUN/WebRTC & Photon Cloud pings).
	STUNAltQoSPort     uint16 = 3479
	GoogleSTUNQoSPort  uint16 = 19302
	PhotonMasterPort   uint16 = 5055
	PhotonGamePingPort uint16 = 5056

	// QoSHandshakePacketsPerFlow limits UDP QoS fake injection strictly to packet #1 so follow-up
	// RTT samples measure pure wire latency with zero serialization inflation.
	QoSHandshakePacketsPerFlow = 1

	// QoSFakesPerHandshakePacket injects 2 lightweight fakes on packet #1 of a UDP QoS flow
	// instead of 6x4=24 fakes across packets #1..#4.
	QoSFakesPerHandshakePacket = 2

	// GameECMPPortMin..GameECMPPortMax reserves a dedicated local UDP port band for universal
	// Tier-1 Game ECMP Smart-Port NAT (strictly below Windows ephemeral 49152..65535 and disjoint
	// from parallel synthesis ports 41000..42999).
	GameECMPPortMin uint16 = 43000
	GameECMPPortMax uint16 = 43127

	// Standard DiffServ Code Points (RFC 2474 / RFC 3246 / RFC 4594) for home-router QoS / WMM.
	DSCPDefault uint8 = 0
	DSCPGameCS4 uint8 = 32 // CS4 (TOS 0x80) for real-time gaming UDP
	DSCPVoiceEF uint8 = 46 // EF  (TOS 0xB8) for Discord Voice UDP
)

// IsRegionalQoSPort reports whether dstPort is a known UDP latency/region QoS probe port
// where only a lightweight packet #1 fake burst should be injected (and ECMP cloning is skipped).
func IsRegionalQoSPort(dstPort uint16) bool {
	switch dstPort {
	case FortniteQoSPort, STUNQoSPort, STUNAltQoSPort, GoogleSTUNQoSPort, PhotonMasterPort, PhotonGamePingPort:
		return true
	default:
		return false
	}
}

// GameHandshakePackets returns how many initial outgoing UDP packets on a game flow to dstPort
// receive ACTIVE_GAME_UDP desync fakes before the handshake phase is counted as done.
func GameHandshakePackets(dstPort uint16) int {
	if IsRegionalQoSPort(dstPort) {
		return QoSHandshakePacketsPerFlow
	}
	return HandshakePacketsPerFlow
}

// GameHandshakeFakeCount returns how many ACTIVE_GAME_UDP fake packets to inject before outgoing
// packet pktCount (1-based) on a game UDP flow to dstPort.
func GameHandshakeFakeCount(dstPort uint16, pktCount int) int {
	if pktCount <= 0 || pktCount > GameHandshakePackets(dstPort) {
		return 0
	}
	if IsRegionalQoSPort(dstPort) {
		return QoSFakesPerHandshakePacket
	}
	return FakesPerHandshakePacket
}

// nonGameExcludedProcesses lists browsers, torrent clients, messengers/calls, VPNs, and system services
// whose UDP traffic on 1024-65535 must NEVER be injected with ACTIVE_GAME_UDP fakes or trigger handle swaps.
// Any process NOT in this set (including ANY new/indie game!) automatically gets full GameFilter bypass!
var nonGameExcludedProcesses = map[string]struct{}{
	// Browsers (WebRTC, QUIC, mDNS)
	"chrome.exe":    {},
	"msedge.exe":    {},
	"firefox.exe":   {},
	"opera.exe":     {},
	"opera_gx.exe":  {},
	"brave.exe":     {},
	"vivaldi.exe":   {},
	"browser.exe":   {}, // Yandex Browser
	"arc.exe":       {},
	"waterfox.exe":  {},
	"librewolf.exe": {},
	"tor.exe":       {},
	// Torrent / P2P clients (uTP / DHT floods hundreds of UDP peers)
	"qbittorrent.exe":     {},
	"utorrent.exe":        {},
	"bittorrent.exe":      {},
	"transmission-qt.exe": {},
	"deluge.exe":          {},
	"deluged.exe":         {},
	"tixati.exe":          {},
	"mediaget.exe":        {},
	"zona.exe":            {},
	// Messengers, Voice & Video Calls (Discord Voice is handled separately by winws2 or zero_ping mode)
	"discord.exe":             {},
	"discordptb.exe":          {},
	"discordcanary.exe":       {},
	"discorddevelopment.exe":  {},
	"discordsystemhelper.exe": {},
	"discord_media.exe":       {},
	// Valve SDR games (Dota 2, CS2): Steam Datagram Relay uses dynamic encrypted relays — never inject UDP fakes!
	"dota2.exe":      {},
	"cs2.exe":        {},
	"telegram.exe":   {},
	"ayugram.exe":    {},
	"kotatogram.exe": {},
	"zoom.exe":       {},
	"teams.exe":      {},
	"ms-teams.exe":   {},
	"skype.exe":      {},
	"viber.exe":      {},
	"whatsapp.exe":   {},
	"vkcalls.exe":    {},
	"telemost.exe":   {},
	"obs64.exe":      {},
	"obs32.exe":      {},
	// System, VPNs, Tunnels & Kordon itself
	"kordon.exe":           {},
	"winws2.exe":           {},
	"svchost.exe":          {},
	"system":               {},
	"lsass.exe":            {},
	"services.exe":         {},
	"dns.exe":              {},
	"ambi.exe":             {},
	"rf-vpn-runner.exe":    {},
	"sing-box.exe":         {},
	"xray.exe":             {},
	"v2ray.exe":            {},
	"v2rayn.exe":           {},
	"hiddify.exe":          {},
	"hiddifycli.exe":       {},
	"nekobox.exe":          {},
	"nekoray.exe":          {},
	"clash-verge.exe":      {},
	"mihomo.exe":           {},
	"tun2socks.exe":        {},
	"shadowsocks.exe":      {},
	"wireguard.exe":        {},
	"wg.exe":               {},
	"amneziawg.exe":        {},
	"amneziavpn.exe":       {},
	"openvpn.exe":          {},
	"openvpnserv.exe":      {},
	"warp-svc.exe":         {},
	"vpnclient_x64.exe":    {}, // SoftEther VPN / VPN Gate
	"vpnclient_x86.exe":    {},
	"vpncmgr_x64.exe":      {},
	"outline.exe":          {},
	"outlineclient.exe":    {},
	"radminvpn.exe":        {},
	"zerotier-one_x64.exe": {},
	"tailscaled.exe":       {},
	"mullvad-daemon.exe":   {},
	"nordvpn-service.exe":  {},
	"protonvpnservice.exe": {},
	"exitlag.exe":          {},
	"gearup.exe":           {},
	// Strict kernel anti-cheats & Riot/FACEIT clients: never inject ACTIVE_GAME_UDP fakes into them
	"vgc.exe":                     {},
	"vgtray.exe":                  {},
	"riotclientservices.exe":      {},
	"riotclientux.exe":            {},
	"riotclientcrashhandler.exe":  {},
	"valorant-win64-shipping.exe": {},
	"league of legends.exe":       {},
	"faceitclient.exe":            {},
	"faceitservice.exe":           {},
	"easyanticheat.exe":           {},
	"easyanticheat_eos.exe":       {},
	"beservice.exe":               {},
	"tslgame_be.exe":              {},
	"zksvc.exe":                   {},
}

// IsExcludedNonGameProcess reports whether exeName (lowercase) belongs to a browser, torrent client,
// call app, VPN, or Windows system service that GameFilter should transparently pass through.
func IsExcludedNonGameProcess(exeName string) bool {
	if exeName == "" {
		return false
	}
	_, excluded := nonGameExcludedProcesses[strings.ToLower(exeName)]
	return excluded
}

// IsDiscordProcess reports whether exeName belongs to Discord desktop/voice client.
func IsDiscordProcess(exeName string) bool {
	switch strings.ToLower(exeName) {
	case "discord.exe", "discordptb.exe", "discordcanary.exe", "discorddevelopment.exe", "discordsystemhelper.exe", "discord_media.exe":
		return true
	}
	return false
}

// ClassifyDiscordUDPFlow determines whether an outbound UDP flow belongs to Discord Voice/Stream.
// When the owning process name is known, ONLY Discord executables match (preventing games like
// Roblox whose match ports overlap 50000..50500 from being misclassified as Discord and skipping
// Game ECMP Smart-Port). The port fallback applies strictly when ownerExe is unknown (empty).
func ClassifyDiscordUDPFlow(ownerExe string, dstPort uint16, includeDiscordVoice bool) bool {
	if IsDiscordProcess(ownerExe) {
		return true
	}
	if ownerExe != "" {
		return false
	}
	return includeDiscordVoice && IsDiscordVoicePort(dstPort)
}

// Options configures optional protocol extensions inside the Handshake-Only Dynamic GameFilter.
type Options struct {
	IncludeGames        bool     // intercept & punch game UDP flows (1024-65535) with ACTIVE_GAME_UDP
	IncludeDiscordVoice bool     // take over Discord Voice/Stream UDP (19294-19344, 50000-50100) with 0ms kernel cutoff
	DiscordECMPPinning  bool     // probe & pin Discord Voice/Stream flows to lowest-RTT, 0%-loss ECMP local UDP ports
	GameECMPPinning     bool     // probe & pin Tier-1 stateless game handshakes (RakNet/Unreal/STUN/DTLS-HVR) to fast ECMP ports
	DSCPQoS             bool     // auto-verified IPv4 DSCP QoS marking (EF=46 Discord Voice, CS4=32 Games)
	BoundIfIndex        uint32   // when > 0, pin WinDivert filters and probe sockets strictly to this physical NIC ifIdx
	ExcludedServerIPs   []string // validated public IPv4 VPN server IPs passed straight through without fakes/ECMP
}

// NATMapping describes one active Discord ECMP Smart-Port SNAT/DNAT binding.
type NATMapping struct {
	OrigSrcPort uint16
	MappedPort  uint16
	DstIP       string
	DstPort     uint16
	ProbeRTTMs  int64
}

// FlowTuple identifies a single outgoing IPv4 UDP flow cleanly (exact 5-tuple minus fixed local IP/proto).
type FlowTuple struct {
	SrcPort uint16
	DstIP   string
	DstPort uint16
}

func (f FlowTuple) String() string {
	return fmt.Sprintf(":%d->%s:%d", f.SrcPort, f.DstIP, f.DstPort)
}

// Stats describes the live status of Kordon's Handshake-Only Dynamic GameFilter.
type Stats struct {
	Running             bool     `json:"running"`
	BypassedServers     int      `json:"bypassed_servers"`
	RecentServers       []string `json:"recent_servers,omitempty"`
	FakesSent           uint64   `json:"fakes_sent"`
	HandshakesDone      uint64   `json:"handshakes_done"`
	ECMPMappedFlows     int      `json:"ecmp_mapped_flows"`
	ECMPBestRTTMs       int64    `json:"ecmp_best_rtt_ms,omitempty"`
	GameECMPMappedFlows int      `json:"game_ecmp_mapped_flows,omitempty"`
	GameECMPBestRTTMs   int64    `json:"game_ecmp_best_rtt_ms,omitempty"`
	DSCPStatus          string   `json:"dscp_status,omitempty"`
	DSCPVoice           uint8    `json:"dscp_voice,omitempty"`
	DSCPGame            uint8    `json:"dscp_game,omitempty"`
	LastError           string   `json:"last_error,omitempty"`
}

// BuildFilter constructs the default WinDivert 2.2 kernel filter expression for game UDP ports
// (excluding Discord Voice ports 19294-19344 / 50000-50100).
func BuildFilter(excludedFlows []FlowTuple) string {
	return BuildFilterWithOptions(excludedFlows, Options{IncludeGames: true})
}

// BuildFilterWithOptions constructs the WinDivert 2.2 kernel filter expression for games and/or
// Discord Voice/Stream UDP ports, excluding loopback, impostor, LAN/private/multicast IPs,
// and all already-established active 5-tuple flows!
func BuildFilterWithOptions(excludedFlows []FlowTuple, opts Options) string {
	var b strings.Builder
	b.WriteString("outbound and ip and udp and not loopback and not impostor and ")
	if opts.BoundIfIndex > 0 {
		fmt.Fprintf(&b, "ifIdx == %d and ", opts.BoundIfIndex)
	}
	if opts.IncludeGames && opts.IncludeDiscordVoice {
		// Full 1024-65535 UDP including Discord Voice (19294-19344, 50000-50100), skipping only SSDP(1900) & mDNS(5353)
		b.WriteString("((udp.DstPort >= 1024 and udp.DstPort <= 1899) or (udp.DstPort >= 1901 and udp.DstPort <= 5352) or (udp.DstPort >= 5354 and udp.DstPort <= 65535))")
	} else if opts.IncludeDiscordVoice {
		// Only Discord Voice & Stream UDP ports (aligned with IsDiscordVoicePort & BuildDiscordNATStaticInboundFilter)
		b.WriteString("((udp.DstPort >= 19200 and udp.DstPort <= 19400) or (udp.DstPort >= 50000 and udp.DstPort <= 50500))")
	} else {
		// Full game UDP port range (1024-65535), cleanly split around SSDP (1900), mDNS (5353),
		// and Discord Voice UDP (19294-19344, 50000-50100 handled by winws2 DiscordVoiceUDP).
		b.WriteString("((udp.DstPort >= 1024 and udp.DstPort <= 1899) or (udp.DstPort >= 1901 and udp.DstPort <= 5352) or (udp.DstPort >= 5354 and udp.DstPort <= 19293) or (udp.DstPort >= 19345 and udp.DstPort <= 49999) or (udp.DstPort >= 50101 and udp.DstPort <= 65535))")
	}
	// Exclude private, CGNAT, loopback, link-local, multicast & broadcast in kernel
	b.WriteString(" and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255)")
	b.WriteString(" and (ip.DstAddr < 100.64.0.0 or ip.DstAddr > 100.127.255.255)")
	b.WriteString(" and (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255)")
	b.WriteString(" and (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)")
	b.WriteString(" and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255)")
	b.WriteString(" and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255)")
	b.WriteString(" and ip.DstAddr < 224.0.0.0")

	// Exclude each established 5-tuple flow individually — NEVER blocks new sockets or next matches
	// to the same AWS/Epic server IP!
	for _, fl := range excludedFlows {
		ip := net.ParseIP(strings.TrimSpace(fl.DstIP)).To4()
		if ip == nil || fl.SrcPort == 0 || fl.DstPort == 0 {
			continue
		}
		fmt.Fprintf(&b, " and (udp.SrcPort != %d or ip.DstAddr != %s or udp.DstPort != %d)",
			fl.SrcPort, ip.String(), fl.DstPort)
	}
	return b.String()
}

// ParseIPv4UDP extracts source/destination IPv4 addresses, UDP ports, and TTL from a raw IPv4 packet.
func ParseIPv4UDP(pkt []byte) (srcIP, dstIP net.IP, srcPort, dstPort uint16, ttl byte, ok bool) {
	if len(pkt) < 28 {
		return nil, nil, 0, 0, 0, false
	}
	if pkt[0]>>4 != 4 {
		return nil, nil, 0, 0, 0, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil, nil, 0, 0, 0, false
	}
	// Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
	if fragOff := binary.BigEndian.Uint16(pkt[6:8]); fragOff&0x3FFF != 0 {
		return nil, nil, 0, 0, 0, false
	}
	ipTotalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ipTotalLen < ihl+8 || ipTotalLen > len(pkt) {
		return nil, nil, 0, 0, 0, false
	}
	if pkt[9] != 17 { // IPPROTO_UDP
		return nil, nil, 0, 0, 0, false
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > ipTotalLen {
		return nil, nil, 0, 0, 0, false
	}
	srcIP = make(net.IP, 4)
	dstIP = make(net.IP, 4)
	copy(srcIP, pkt[12:16])
	copy(dstIP, pkt[16:20])
	ttl = pkt[8]
	srcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	return srcIP, dstIP, srcPort, dstPort, ttl, true
}

// NormalizeFragmentedRakNetOCR1 detects an IPv4 first fragment (MF=1, offset=0) carrying a
// RakNet OpenConnectionRequest1 (0x05 + rakNetMagic) handshake and returns a clean, unfragmented
// copy capped at 1464 bytes of UDP payload (<= 1492 bytes IPv4 on a 20-byte header) with a fresh
// IP ID so trailing fragments cannot collide in any IPv4 reassembly cache.
func NormalizeFragmentedRakNetOCR1(pkt []byte, newIPID uint16) ([]byte, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8+18 {
		return nil, false
	}
	fragOff := binary.BigEndian.Uint16(pkt[6:8])
	if (fragOff&0x2000) == 0 || (fragOff&0x1FFF) != 0 {
		return nil, false
	}
	ipTotalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ipTotalLen < ihl+8+18 || ipTotalLen > len(pkt) {
		return nil, false
	}
	origUDPLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if origUDPLen < 8+18 || ihl+origUDPLen <= ipTotalLen {
		return nil, false
	}
	fragPayload := pkt[ihl+8 : ipTotalLen]
	if len(fragPayload) < 18 || fragPayload[0] != 0x05 || !bytes.Equal(fragPayload[1:17], rakNetMagic) {
		return nil, false
	}
	targetPayloadLen := min(len(fragPayload), 1464)
	norm := make([]byte, ihl+8+targetPayloadLen)
	copy(norm[:ihl+8+18], pkt[:ihl+8+18])
	binary.BigEndian.PutUint16(norm[2:4], uint16(len(norm)))
	binary.BigEndian.PutUint16(norm[4:6], newIPID)
	binary.BigEndian.PutUint16(norm[6:8], 0)
	norm[10], norm[11] = 0, 0
	binary.BigEndian.PutUint16(norm[10:12], ipv4Checksum(norm[:ihl]))
	binary.BigEndian.PutUint16(norm[ihl+4:ihl+6], uint16(8+targetPayloadLen))
	norm[ihl+6], norm[ihl+7] = 0, 0
	binary.BigEndian.PutUint16(norm[ihl+6:ihl+8], udpChecksum(norm[12:16], norm[16:20], norm[ihl:]))
	return norm, true
}

// BuildFakeUDPPacket crafts a complete valid IPv4+UDP packet carrying fakePayload (e.g. ACTIVE_GAME_UDP.bin)
// with the exact same 5-tuple as origPkt and RFC-compliant IPv4 + UDP checksums.
func BuildFakeUDPPacket(origPkt []byte, fakePayload []byte, ipID uint16) ([]byte, net.IP, uint16, bool) {
	srcIP, dstIP, srcPort, dstPort, ttl, ok := ParseIPv4UDP(origPkt)
	if !ok {
		return nil, nil, 0, false
	}
	if len(fakePayload) == 0 {
		return nil, nil, 0, false
	}
	// Keep total IPv4 packet safely below 1500/1400 MTU so it never fragments.
	payload := fakePayload
	if len(payload) > 1360 {
		payload = payload[:1360]
	}
	if ttl < 64 {
		ttl = 64
	}

	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	out := make([]byte, totalLen)

	// IPv4 header (20 bytes)
	out[0] = 0x45 // Version 4, IHL 5 (20 bytes)
	out[1] = 0x00 // DSCP/ECN
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], ipID)
	binary.BigEndian.PutUint16(out[6:8], 0x4000) // Don't Fragment
	out[8] = ttl
	out[9] = 17 // UDP
	// Checksum out[10:12] computed below
	copy(out[12:16], srcIP)
	copy(out[16:20], dstIP)
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))

	// UDP header (8 bytes)
	binary.BigEndian.PutUint16(out[20:22], srcPort)
	binary.BigEndian.PutUint16(out[22:24], dstPort)
	binary.BigEndian.PutUint16(out[24:26], uint16(udpLen))
	// Payload
	copy(out[28:], payload)
	// UDP checksum (IPv4 pseudo-header + UDP header + payload)
	binary.BigEndian.PutUint16(out[26:28], udpChecksum(srcIP, dstIP, out[20:]))

	return out, dstIP, dstPort, true
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(srcIP, dstIP, udpSeg []byte) uint16 {
	var sum uint32
	// Pseudo-header: srcIP(4) + dstIP(4) + zero(1) + proto(1=17) + udpLen(2)
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(17)
	sum += uint32(len(udpSeg))

	for i := 0; i+1 < len(udpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)%2 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		return 0xFFFF // RFC 768: transmitted zero checksum is sent as 0xFFFF
	}
	return cs
}

// GetIPv4DSCP returns the 6-bit DiffServ Code Point from an IPv4 packet header.
func GetIPv4DSCP(pkt []byte) (uint8, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return 0, false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return 0, false
	}
	return pkt[1] >> 2, true
}

// SetIPv4DSCP writes the 6-bit DSCP field in an IPv4 packet header while preserving the
// two lower ECN bits and recalculating only the IPv4 header checksum (UDP checksum unchanged).
func SetIPv4DSCP(pkt []byte, dscp uint8) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl {
		return false
	}
	pkt[1] = ((dscp & 0x3F) << 2) | (pkt[1] & 0x03)
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:ihl]))
	return true
}

type dscpProbeStats struct {
	sent  int
	ok    int
	avgMs int64
}

type dscpVerdict struct {
	voiceDSCP uint8
	gameDSCP  uint8
	status    string
}

// evaluateDSCPProbe selects safe DSCP markings based on interleaved single-socket A/B/C STUN probes.
// Requires strictly 0% loss (ok == sent) on baseline, CS4, and EF and rejects >2x (+40ms floor) latency
// inflation; if EF is degraded, disables DSCP completely rather than downgrading voice to CS4.
func evaluateDSCPProbe(base, cs4, ef dscpProbeStats) dscpVerdict {
	if base.sent <= 0 || base.ok < base.sent {
		return dscpVerdict{status: "unverified"}
	}
	maxAllowedMs := max(base.avgMs*2, base.avgMs+40)
	cs4OK := cs4.sent > 0 && cs4.ok == cs4.sent && cs4.avgMs <= maxAllowedMs
	efOK := ef.sent > 0 && ef.ok == ef.sent && ef.avgMs <= maxAllowedMs

	switch {
	case cs4OK && efOK:
		return dscpVerdict{voiceDSCP: DSCPVoiceEF, gameDSCP: DSCPGameCS4, status: "ok"}
	case cs4OK && !efOK:
		return dscpVerdict{voiceDSCP: DSCPDefault, gameDSCP: DSCPDefault, status: "degraded_ef"}
	case !cs4OK && efOK:
		return dscpVerdict{voiceDSCP: DSCPVoiceEF, gameDSCP: DSCPDefault, status: "degraded_cs4"}
	default:
		return dscpVerdict{status: "blocked"}
	}
}

const (
	// ecmpProbeSSRCMagic marks Kordon's own 74-byte Discord IP Discovery probe packets
	// ("KOR\0") so stray late replies can be cleanly dropped and never reach Discord.exe.
	ecmpProbeSSRCMagic uint32 = 0x4B4F5200
	ecmpProbeSSRCMask  uint32 = 0xFFFFFF00
)

// IsDiscordVoicePort reports whether port falls within Discord's Voice/Stream UDP server port bands.
func IsDiscordVoicePort(port uint16) bool {
	return (port >= 19200 && port <= 19400) || (port >= 50000 && port <= 50500)
}

// BuildDiscordNATStaticInboundFilter constructs a single persistent WinDivert 2.2 inbound filter
// matching ONLY returning UDP traffic from Discord Voice/Stream server port bands.
// Opened ONCE at GameFilter startup (before any anti-cheat/game starts), it eliminates ALL
// runtime WinDivertOpen/WinDivertClose WFP kernel transactions on 60s Discord port rotations
// and prevents FWP_E_IN_USE (0x8032000A) errors while touching 0 game traffic.
func BuildDiscordNATStaticInboundFilter() string {
	return "inbound and ip and udp and not loopback and not impostor and ((udp.SrcPort >= 19200 and udp.SrcPort <= 19400) or (udp.SrcPort >= 50000 and udp.SrcPort <= 50500))"
}

// BuildStaticECMPInboundFilter constructs a single persistent WinDivert 2.2 inbound filter
// covering enabled Discord Voice source-port bands and/or Kordon's reserved Game ECMP local
// port band (43000..43127). Opened ONCE at GameFilter startup, it eliminates ALL runtime
// WFP transactions across Discord rotations and game matches.
func BuildStaticECMPInboundFilter(opts Options) string {
	var clauses []string
	if opts.IncludeDiscordVoice && opts.DiscordECMPPinning {
		clauses = append(clauses, "((udp.SrcPort >= 19200 and udp.SrcPort <= 19400) or (udp.SrcPort >= 50000 and udp.SrcPort <= 50500))")
	}
	if opts.IncludeGames && opts.GameECMPPinning {
		clauses = append(clauses, fmt.Sprintf("(udp.DstPort >= %d and udp.DstPort <= %d)", GameECMPPortMin, GameECMPPortMax))
	}
	if len(clauses) == 0 {
		return ""
	}
	ifIdxPrefix := ""
	if opts.BoundIfIndex > 0 {
		ifIdxPrefix = fmt.Sprintf("ifIdx == %d and ", opts.BoundIfIndex)
	}
	return "inbound and ip and udp and not loopback and not impostor and " + ifIdxPrefix + "(" + strings.Join(clauses, " or ") + ")"
}

// GameHandshakeProto identifies cryptographically stateless Tier-1 UDP game handshakes that are
// safe to race across multiple local ECMP candidate ports on Packet #1 before a session exists.
type GameHandshakeProto uint8

const (
	ProtoNone GameHandshakeProto = iota
	ProtoRakNet
	ProtoSTUN
	ProtoDTLS
	ProtoUnreal
	ProtoRobloxRna
	ProtoSource
)

func (p GameHandshakeProto) String() string {
	switch p {
	case ProtoRakNet:
		return "RakNet"
	case ProtoSTUN:
		return "STUN"
	case ProtoDTLS:
		return "DTLS"
	case ProtoUnreal:
		return "Unreal"
	case ProtoRobloxRna:
		return "Roblox-Rna"
	case ProtoSource:
		return "Source"
	default:
		return "none"
	}
}

var (
	rakNetMagic     = []byte{0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78}
	stunMagicCookie = uint32(0x2112A442)
)

const (
	rakNetProbeMagic     uint64 = 0x4B4F524E00000000 // "KORN\0\0\0\0"
	rakNetProbeMagicMask uint64 = 0xFFFFFFFFFFFF0000
)

// BuildRakNetUnconnectedPing builds a 33-byte RakNet ID_UNCONNECTED_PING (0x01) probe packet
// embedding Kordon's "KORN" magic, candidate slot, and probe index in the echoed timestamp.
func BuildRakNetUnconnectedPing(slot uint8, probeIdx int) []byte {
	pkt := make([]byte, 33)
	pkt[0] = 0x01
	binary.BigEndian.PutUint64(pkt[1:9], rakNetProbeMagic|(uint64(slot)<<8)|uint64(probeIdx&0xFF))
	copy(pkt[9:25], rakNetMagic)
	binary.BigEndian.PutUint64(pkt[25:33], rakNetProbeMagic|uint64(slot))
	return pkt
}

// ParseRakNetUnconnectedPong validates a RakNet ID_UNCONNECTED_PONG (0x1C) reply against
// Kordon's "KORN" timestamp tag and candidate slot, returning the echoed probe index.
func ParseRakNetUnconnectedPong(payload []byte, expectedSlot uint8) (probeIdx int, ok bool) {
	if len(payload) < 33 || payload[0] != 0x1C || !bytes.Equal(payload[17:33], rakNetMagic) {
		return 0, false
	}
	ts := binary.BigEndian.Uint64(payload[1:9])
	if (ts&rakNetProbeMagicMask) != rakNetProbeMagic || uint8((ts>>8)&0xFF) != expectedSlot {
		return 0, false
	}
	return int(ts & 0xFF), true
}

// IsKordonRakNetProbeReply reports whether a raw inbound IPv4+UDP packet is a delayed
// RakNet ID_UNCONNECTED_PONG (0x1C) reply carrying Kordon's "KORN" probe tag.
func IsKordonRakNetProbeReply(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	p := pkt[ihl+8 : end]
	if len(p) < 33 || p[0] != 0x1C || !bytes.Equal(p[17:33], rakNetMagic) {
		return false
	}
	return (binary.BigEndian.Uint64(p[1:9]) & rakNetProbeMagicMask) == rakNetProbeMagic
}

// IsRakNetUnconnectedPing reports whether pkt is an unfragmented IPv4+UDP RakNet
// ID_UNCONNECTED_PING (0x01) or ID_UNCONNECTED_PING_OPEN_CONNECTIONS (0x02) packet.
func IsRakNetUnconnectedPing(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	if fragOff := binary.BigEndian.Uint16(pkt[6:8]); fragOff&0x3FFF != 0 {
		return false
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	p := pkt[ihl+8 : end]
	return len(p) >= 25 && (p[0] == 0x01 || p[0] == 0x02) && bytes.Equal(p[9:25], rakNetMagic)
}

// IsUnrealGameExe reports whether exeName belongs to a known Unreal Engine game using
// StatelessConnectHandlerComponent (excluding any anti-cheat/non-game process).
func IsUnrealGameExe(exeName string) bool {
	low := strings.ToLower(strings.TrimSpace(exeName))
	if low == "" || IsExcludedNonGameProcess(low) {
		return false
	}
	switch low {
	case "fortniteclient-win64-shipping.exe",
		"tslgame.exe",
		"rocketleague.exe",
		"discovery.exe",
		"arkascended.exe",
		"shootergame.exe",
		"sotgame.exe",
		"squadgame.exe",
		"pioneergame.exe",
		"borderlands3.exe",
		"wonderlands.exe":
		return true
	}
	return strings.HasSuffix(low, "-win64-shipping.exe") || strings.HasSuffix(low, "-wingdk-shipping.exe")
}

// DetectGameStatelessHandshake inspects a raw outgoing IPv4+UDP Packet #1 and classifies whether
// it is a Tier-1 stateless handshake safe for parallel ECMP Smart-Port probing.
// Regional QoS ports (:22222, :3478, :3479, :19302, :5055, :5056) are intentionally excluded so
// multi-datacenter ping sweeps never exhaust the reserved port pool.
func DetectGameStatelessHandshake(pkt []byte, ownerExe string) (GameHandshakeProto, []byte) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return ProtoNone, nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return ProtoNone, nil
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort == 443 || dstPort == 53 || IsExcludedNonGameProcess(ownerExe) {
		return ProtoNone, nil
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	payload := pkt[ihl+8 : end]
	if len(payload) < 9 {
		return ProtoNone, nil
	}

	// Explicit-magic stateless protocols are matched BEFORE regional QoS / Discord port guards
	// so Minecraft Bedrock servers listening on port 3478 (e.g. Cloudflare Spectrum) are never skipped.
	// 1. RakNet OpenConnectionRequest1 (Roblox, Minecraft Bedrock, etc.)
	if len(payload) >= 18 && payload[0] == 0x05 && bytes.Equal(payload[1:17], rakNetMagic) {
		return ProtoRakNet, payload
	}
	// 2. Source / GoldSrc / Quake3 stateless getchallenge (0xFFFFFFFF + 'q' or "getchallenge")
	if len(payload) >= 9 && len(payload) <= 96 &&
		payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF &&
		(payload[4] == 'q' || bytes.HasPrefix(payload[4:], []byte("getchallenge"))) {
		return ProtoSource, payload
	}

	if IsDiscordVoicePort(dstPort) {
		return ProtoNone, nil
	}
	// 3. DTLS ClientHello with cookie_len == 0 (stateless HelloVerifyRequest phase;
	// matched before IsRegionalQoSPort for Bedrock NetherNet/WebRTC muxed on :3478,
	// RFC 7983-disjoint from STUN 0x00 0x01).
	if len(payload) >= 61 && payload[0] == 0x16 && payload[1] == 0xFE && (payload[2] == 0xFD || payload[2] == 0xFF) && payload[13] == 0x01 {
		sessLen := int(payload[59])
		if 60+sessLen < len(payload) && payload[60+sessLen] == 0 {
			return ProtoDTLS, payload
		}
	}
	if IsRegionalQoSPort(dstPort) {
		return ProtoNone, nil
	}
	// 4. Unreal Engine StatelessConnectHandlerComponent initial handshake packet
	if IsUnrealGameExe(ownerExe) && len(payload) >= 20 && len(payload) <= 128 {
		return ProtoUnreal, payload
	}
	return ProtoNone, nil
}

// IsRobloxGameExe reports whether exeName belongs to the Roblox desktop/UWP client.
func IsRobloxGameExe(exeName string) bool {
	switch strings.ToLower(strings.TrimSpace(exeName)) {
	case "robloxplayerbeta.exe", "windows10universal.exe":
		return true
	default:
		return false
	}
}

// IsRobloxUDMUXIP reports whether ip belongs to Roblox's AS22697 UDMUX edge prefix (128.116.0.0/16).
func IsRobloxUDMUXIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 128 && v4[1] == 116
}

// DetectRobloxRnaHandshake matches Roblox's modern RbxTransportRnaExp UDP join Packet #1
// destined for Roblox UDMUX game servers (128.116.0.0/16:49152-65535), excluding legacy RakNet
// (which is handled by DetectGameStatelessHandshake).
func DetectRobloxRnaHandshake(pkt []byte, ownerExe string) (GameHandshakeProto, []byte) {
	if !IsRobloxGameExe(ownerExe) || len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return ProtoNone, nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return ProtoNone, nil
	}
	dstIP := net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if !IsRobloxUDMUXIP(dstIP) || dstPort < 49152 {
		return ProtoNone, nil
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	payload := pkt[ihl+8 : end]
	if len(payload) < 16 {
		return ProtoNone, nil
	}
	if len(payload) >= 18 && payload[0] == 0x05 && bytes.Equal(payload[1:17], rakNetMagic) {
		return ProtoNone, nil
	}
	return ProtoRobloxRna, payload
}

// DetectActiveMatchQoSHandshake matches Fortnite/Unreal UDPQoS (:22222) probes ONLY when the caller
// confirms an active ECMP-mapped game match already exists on the same destination server IP.
func DetectActiveMatchQoSHandshake(pkt []byte, ownerExe string) (GameHandshakeProto, []byte) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return ProtoNone, nil
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return ProtoNone, nil
	}
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != FortniteQoSPort || !IsUnrealGameExe(ownerExe) {
		return ProtoNone, nil
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	payload := pkt[ihl+8 : end]
	if len(payload) < 8 || len(payload) > 128 {
		return ProtoNone, nil
	}
	return ProtoUnreal, payload
}

// ValidateGameStatelessReply strictly validates that replyPayload is a genuine stateless
// handshake response matching proto and reqPayload (rejecting stateful ServerHello packets).
func ValidateGameStatelessReply(proto GameHandshakeProto, reqPayload, replyPayload []byte) bool {
	switch proto {
	case ProtoRakNet:
		return len(replyPayload) >= 17 && replyPayload[0] == 0x06 && bytes.Equal(replyPayload[1:17], rakNetMagic)
	case ProtoSTUN:
		return len(reqPayload) >= 20 && len(replyPayload) >= 20 &&
			replyPayload[0] == 0x01 && replyPayload[1] == 0x01 &&
			binary.BigEndian.Uint32(replyPayload[4:8]) == stunMagicCookie &&
			bytes.Equal(replyPayload[8:20], reqPayload[8:20])
	case ProtoDTLS:
		// Accept ONLY stateless HelloVerifyRequest (handshake type 0x03), never stateful ServerHello (0x02).
		return len(replyPayload) >= 14 && replyPayload[0] == 0x16 && replyPayload[1] == 0xFE && replyPayload[13] == 0x03
	case ProtoUnreal:
		return len(replyPayload) >= 8 && len(replyPayload) <= 256
	case ProtoSource:
		return len(replyPayload) >= 9 && len(replyPayload) <= 512 &&
			replyPayload[0] == 0xFF && replyPayload[1] == 0xFF && replyPayload[2] == 0xFF && replyPayload[3] == 0xFF &&
			(replyPayload[4] == 'A' || bytes.HasPrefix(replyPayload[4:], []byte("challengeResponse")))
	default:
		return false
	}
}

// IsInboundQUICLongHeader reports whether a raw inbound IPv4+UDP packet carries a QUIC v1 Long Header
// (first byte 0xC0..0xFF, version 0x00000001). Strictly disjoint from RTP/RTCP (0x80..0xBF),
// DTLS (0x14..0x3F), TURN (0x40..0x4F), and STUN/Discord IP Discovery (0x00..0x01).
func IsInboundQUICLongHeader(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	end := len(pkt)
	if ipTotal := int(binary.BigEndian.Uint16(pkt[2:4])); ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	p := pkt[ihl+8 : end]
	if len(p) < 6 {
		return false
	}
	return (p[0]&0xC0) == 0xC0 && p[1] == 0x00 && p[2] == 0x00 && p[3] == 0x00 && p[4] == 0x01
}

// BuildDiscordNATInboundFilter constructs an ultra-narrow WinDivert 2.2 inbound filter
// matching ONLY packets returning from active NAT-mapped Discord Voice/Stream servers
// to Kordon's pinned ECMP local UDP ports. Returns empty string if no mappings are active.
func BuildDiscordNATInboundFilter(mappings []NATMapping) string {
	var clauses []string
	for _, m := range mappings {
		ip := net.ParseIP(strings.TrimSpace(m.DstIP)).To4()
		if ip == nil || m.DstPort == 0 || m.MappedPort == 0 {
			continue
		}
		clauses = append(clauses, fmt.Sprintf(
			"(ip.SrcAddr == %s and udp.SrcPort == %d and udp.DstPort == %d)",
			ip.String(), m.DstPort, m.MappedPort,
		))
	}
	if len(clauses) == 0 {
		return ""
	}
	return "inbound and ip and udp and not loopback and not impostor and (" + strings.Join(clauses, " or ") + ")"
}

// IsDiscordDiscoveryPacket reports whether a raw IPv4+UDP packet carries a standard
// 74-byte Discord IP Discovery ("echo") request (Type=0x0001, Length=0x0046).
// Never matches mid-call RTP/RTCP (first byte 0x80..0xBF) or DTLS (0x14..0x17).
func IsDiscordDiscoveryPacket(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8+74 {
		return false
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen != 8+74 {
		return false
	}
	p := pkt[ihl+8 : ihl+8+74]
	return p[0] == 0x00 && p[1] == 0x01 && p[2] == 0x00 && p[3] == 0x46
}

// IsOwnDiscordProbePacket reports whether pkt is a 74-byte Discord IP Discovery request carrying
// Kordon's own ecmpProbeSSRCMagic ("KOR\0") tag so forwarded copies (e.g. exiting a TUN VPN)
// can never trigger recursive ECMP Smart-Port probing.
func IsOwnDiscordProbePacket(pkt []byte) bool {
	if !IsDiscordDiscoveryPacket(pkt) {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	p := pkt[ihl+8 : ihl+8+74]
	ssrc := binary.BigEndian.Uint32(p[4:8])
	return (ssrc & ecmpProbeSSRCMask) == ecmpProbeSSRCMagic
}

// BuildDiscordDiscoveryRequest constructs a standard 74-byte Discord IP Discovery request.
func BuildDiscordDiscoveryRequest(ssrc uint32) []byte {
	req := make([]byte, 74)
	req[0] = 0x00
	req[1] = 0x01 // Request
	req[2] = 0x00
	req[3] = 0x46 // Length = 70
	binary.BigEndian.PutUint32(req[4:8], ssrc)
	return req
}

// IsDiscordDiscoveryResponse checks whether a UDP payload is a valid 74-byte Discord
// IP Discovery response matching expectedSSRC.
func IsDiscordDiscoveryResponse(payload []byte, expectedSSRC uint32) bool {
	if len(payload) != 74 {
		return false
	}
	if payload[0] != 0x00 || payload[1] != 0x02 || payload[2] != 0x00 || payload[3] != 0x46 {
		return false
	}
	return binary.BigEndian.Uint32(payload[4:8]) == expectedSSRC
}

// IsKordonProbeDiscoveryResponse reports whether a raw inbound IPv4+UDP packet is a
// delayed IP Discovery response belonging to Kordon's own ECMP prober (SSRC "KOR*").
func IsKordonProbeDiscoveryResponse(pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8+74 {
		return false
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen != 8+74 {
		return false
	}
	p := pkt[ihl+8 : ihl+8+74]
	if p[0] != 0x00 || p[1] != 0x02 || p[2] != 0x00 || p[3] != 0x46 {
		return false
	}
	return (binary.BigEndian.Uint32(p[4:8]) & ecmpProbeSSRCMask) == ecmpProbeSSRCMagic
}

// RewriteUDPSrcPort rewrites the UDP source port in-place on a raw IPv4+UDP packet
// and recalculates the RFC 768 UDP checksum.
func RewriteUDPSrcPort(pkt []byte, newSrcPort uint16) bool {
	return rewriteUDPPort(pkt, 0, newSrcPort)
}

// RewriteUDPDstPort rewrites the UDP destination port in-place on a raw IPv4+UDP packet
// and recalculates the RFC 768 UDP checksum.
func RewriteUDPDstPort(pkt []byte, newDstPort uint16) bool {
	return rewriteUDPPort(pkt, 2, newDstPort)
}

func rewriteUDPPort(pkt []byte, portOffset int, newPort uint16) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return false
	}
	ipTotal := int(binary.BigEndian.Uint16(pkt[2:4]))
	end := len(pkt)
	if ipTotal >= ihl+8 && ipTotal <= len(pkt) {
		end = ipTotal
	}
	if udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])); udpLen >= 8 && ihl+udpLen <= end {
		end = ihl + udpLen
	}
	udpSeg := pkt[ihl:end]
	binary.BigEndian.PutUint16(udpSeg[portOffset:portOffset+2], newPort)
	udpSeg[6], udpSeg[7] = 0, 0
	binary.BigEndian.PutUint16(udpSeg[6:8], udpChecksum(pkt[12:16], pkt[16:20], udpSeg))
	return true
}
