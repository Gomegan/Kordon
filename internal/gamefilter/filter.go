package gamefilter

import (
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
)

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
	// Valve SDR games (Dota 2, CS2): Steam Datagram Relay uses dynamic encrypted relays — never inject UDP fakes!
	"dota2.exe": {},
	"cs2.exe":   {},
	"telegram.exe":      {},
	"ayugram.exe":       {},
	"kotatogram.exe":    {},
	"zoom.exe":          {},
	"teams.exe":         {},
	"ms-teams.exe":      {},
	"skype.exe":         {},
	"viber.exe":         {},
	"whatsapp.exe":      {},
	"vkcalls.exe":       {},
	"telemost.exe":      {},
	"obs64.exe":         {},
	"obs32.exe":         {},
	// System, VPNs, Tunnels & Kordon itself
	"kordon.exe":          {},
	"winws2.exe":          {},
	"svchost.exe":         {},
	"system":              {},
	"lsass.exe":           {},
	"services.exe":        {},
	"dns.exe":             {},
	"ambi.exe":            {},
	"sing-box.exe":        {},
	"xray.exe":            {},
	"v2ray.exe":           {},
	"v2rayn.exe":          {},
	"hiddify.exe":         {},
	"hiddifycli.exe":      {},
	"nekobox.exe":         {},
	"nekoray.exe":         {},
	"clash-verge.exe":     {},
	"mihomo.exe":          {},
	"tun2socks.exe":       {},
	"shadowsocks.exe":     {},
	"wireguard.exe":       {},
	"wg.exe":              {},
	"amneziawg.exe":       {},
	"amneziavpn.exe":      {},
	"openvpn.exe":         {},
	"openvpnserv.exe":     {},
	"warp-svc.exe":        {},
	"vpnclient_x64.exe":   {}, // SoftEther VPN / VPN Gate
	"vpnclient_x86.exe":   {},
	"vpncmgr_x64.exe":     {},
	"outline.exe":         {},
	"outlineclient.exe":   {},
	"radminvpn.exe":       {},
	"zerotier-one_x64.exe": {},
	"tailscaled.exe":      {},
	"mullvad-daemon.exe":  {},
	"nordvpn-service.exe": {},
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
	case "discord.exe", "discordptb.exe", "discordcanary.exe", "discorddevelopment.exe", "discordsystemhelper.exe":
		return true
	}
	return false
}

// Options configures optional protocol extensions inside the Handshake-Only Dynamic GameFilter.
type Options struct {
	IncludeGames        bool // intercept & punch game UDP flows (1024-65535) with ACTIVE_GAME_UDP
	IncludeDiscordVoice bool // take over Discord Voice/Stream UDP (19294-19344, 50000-50100) with 0ms kernel cutoff
	DiscordECMPPinning  bool // probe & pin Discord Voice/Stream flows to lowest-RTT, 0%-loss ECMP local UDP ports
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
	Running         bool     `json:"running"`
	BypassedServers int      `json:"bypassed_servers"`
	RecentServers   []string `json:"recent_servers,omitempty"`
	FakesSent       uint64   `json:"fakes_sent"`
	HandshakesDone  uint64   `json:"handshakes_done"`
	ECMPMappedFlows int      `json:"ecmp_mapped_flows"`
	ECMPBestRTTMs   int64    `json:"ecmp_best_rtt_ms,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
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
	if pkt[9] != 17 { // IPPROTO_UDP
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
	udpSeg := pkt[ihl:end]
	binary.BigEndian.PutUint16(udpSeg[portOffset:portOffset+2], newPort)
	udpSeg[6], udpSeg[7] = 0, 0
	binary.BigEndian.PutUint16(udpSeg[6:8], udpChecksum(pkt[12:16], pkt[16:20], udpSeg))
	return true
}
