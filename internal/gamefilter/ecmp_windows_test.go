//go:build windows

package gamefilter

import (
	"encoding/binary"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestECMPProbeServerSelectsFastestZeroLossBranch spins up a mock Discord IP Discovery
// UDP echo server on 127.0.0.1 that simulates Rostelecom's split ECMP behavior:
// ports with (port % 3 == 0) suffer +160ms latency & drop packet #3, other ports reply in 10ms
// preceded by a 1200-byte QUIC v1 Long Header reply (proving probeServer no longer aborts on WSAEMSGSIZE).
func TestECMPProbeServerSelectsFastestZeroLossBranch(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock discord server: %v", err)
	}
	defer srvConn.Close()

	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	fakeQUIC := make([]byte, 1200)
	fakeQUIC[0], fakeQUIC[1], fakeQUIC[2], fakeQUIC[3], fakeQUIC[4] = 0xC0, 0x00, 0x00, 0x00, 0x01

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n != 74 || buf[0] != 0x00 || buf[1] != 0x01 || buf[2] != 0x00 || buf[3] != 0x46 {
				continue
			}
			pktCopy := append([]byte(nil), buf[:n]...)
			clientAddr := *addr
			go func() {
				// Simulate bad ECMP bucket (~33% of ports): slow + drop packet #3
				isBad := (clientAddr.Port % 3) == 0
				ssrc := binary.BigEndian.Uint32(pktCopy[4:8])
				probeIdx := (ssrc >> 5) & 0x07
				if isBad {
					if probeIdx == 2 {
						return // drop packet #3 on bad ECMP branch
					}
					time.Sleep(160 * time.Millisecond)
				} else {
					// Inject oversized 1200-byte QUIC reply BEFORE the 74-byte Discovery reply
					_, _ = srvConn.WriteToUDP(fakeQUIC, &clientAddr)
					time.Sleep(10 * time.Millisecond)
				}
				resp := make([]byte, 74)
				resp[0], resp[1], resp[2], resp[3] = 0x00, 0x02, 0x00, 0x46
				copy(resp[4:8], pktCopy[4:8])
				copy(resp[8:], "127.0.0.1")
				binary.BigEndian.PutUint16(resp[72:74], uint16(clientAddr.Port))
				_, _ = srvConn.WriteToUDP(resp, &clientAddr)
			}()
		}
	}()

	mgr := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	defer mgr.Stop()

	results, tested := mgr.probeServer(ecmpServerKey{DstIP: "127.0.0.1", DstPort: srvPort})
	defer closeProbeResults(results, -1, -1)

	if tested != ecmpDiscordProbeCandidates {
		t.Fatalf("expected %d candidates tested, got %d", ecmpDiscordProbeCandidates, tested)
	}
	if len(results) == 0 {
		t.Fatalf("expected surviving ECMP probe candidates, got 0")
	}

	winner := results[0]
	if winner.replies != ecmpDiscordProbeCount {
		t.Fatalf("expected winner with %d/%d replies (0%% loss), got %d/%d", ecmpDiscordProbeCount, ecmpDiscordProbeCount, winner.replies, ecmpDiscordProbeCount)
	}
	if winner.avgMs > 80 {
		t.Fatalf("expected fast ECMP branch (<=80ms), got %dms (port=%d)", winner.avgMs, winner.cand.port)
	}
	if winner.cand.port%3 == 0 {
		t.Fatalf("prober picked simulated bad ECMP port %d instead of fast branch!", winner.cand.port)
	}

	// Ensure all probe ports were cleanly unregistered after probeServer returned
	if mgr.IsProbePort(winner.cand.port) {
		t.Fatalf("probe port %d was not cleared from probePorts after probeServer returned", winner.cand.port)
	}
}

func TestECMPGameProbeSelectsFastPortWithinReservedBand(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock RakNet server: %v", err)
	}
	defer srvConn.Close()
	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	// Simulate 3 Rostelecom ECMP branch classes across 8 consecutive reserved ports:
	//   port % 3 == 0 -> flat fast (8, 8, 8, 8 ms) -> MUST WIN!
	//   port % 3 == 1 -> congested oscillating (8, 8, 140, 10 ms) -> MUST LOSE to flat!
	//   port % 3 == 2 -> slow (170 ms) -> MUST LOSE!
	var reqMu sync.Mutex
	reqCounts := make(map[int]int)
	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n < 18 || buf[0] != 0x05 {
				continue
			}
			clientAddr := *addr
			reqMu.Lock()
			reqCounts[clientAddr.Port]++
			reqIdx := reqCounts[clientAddr.Port]
			reqMu.Unlock()

			go func(idx int) {
				var delay time.Duration
				switch clientAddr.Port % 3 {
				case 0:
					delay = 8 * time.Millisecond
				case 1:
					if idx == 3 {
						delay = 140 * time.Millisecond
					} else if idx == 4 {
						delay = 10 * time.Millisecond
					} else {
						delay = 8 * time.Millisecond
					}
				default:
					delay = 170 * time.Millisecond
				}
				time.Sleep(delay)
				reply := make([]byte, 28)
				reply[0] = 0x06 // OpenConnectionReply1
				copy(reply[1:17], rakNetMagic)
				_, _ = srvConn.WriteToUDP(reply, &clientAddr)
			}(reqIdx)
		}
	}()

	mgr := newECMPManager(nil, Options{IncludeGames: true, GameECMPPinning: true})
	defer mgr.Stop()

	req := make([]byte, 64)
	req[0] = 0x05
	copy(req[1:17], rakNetMagic)
	req[17] = 0x05

	results, tested := mgr.probeGameServer(ecmpServerKey{DstIP: "127.0.0.1", DstPort: srvPort}, ProtoRakNet, req)
	defer closeProbeResults(results, -1, -1)

	if tested != ecmpRakNetProbeCandidates {
		t.Fatalf("expected %d game ECMP candidates tested, got %d", ecmpRakNetProbeCandidates, tested)
	}
	if len(results) == 0 {
		t.Fatalf("expected surviving RakNet ECMP candidates, got 0")
	}
	winner := results[0]
	if winner.cand.port < GameECMPPortMin || winner.cand.port > GameECMPPortMax {
		t.Fatalf("winner port %d outside reserved band %d..%d", winner.cand.port, GameECMPPortMin, GameECMPPortMax)
	}
	if winner.replies != ecmpGameProbeCount || winner.cand.port%3 != 0 || winner.maxMs > 60 {
		t.Fatalf("expected flat port%%3==0 %d/%d winner (maxMs<=60), got port=%d replies=%d avgMs=%d maxMs=%d scoreMs=%d",
			ecmpGameProbeCount, ecmpGameProbeCount, winner.cand.port, winner.replies, winner.avgMs, winner.maxMs, winner.scoreMs)
	}
	if mgr.ProbePortKind(winner.cand.port) != probeKindNone {
		t.Fatalf("game probe port %d was not unregistered after probeGameServer returned", winner.cand.port)
	}
}

func TestECMPGameProbeRakNetPingSelectsCleanZeroLossBranch(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock RakNet ping server: %v", err)
	}
	defer srvConn.Close()
	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			// Respond ONLY to UnconnectedPing (0x01), ignoring OCR1 (0x05) like an anti-DDoS drop.
			if n < 33 || buf[0] != 0x01 {
				continue
			}
			reqCopy := append([]byte(nil), buf[:n]...)
			clientAddr := *addr
			go func() {
				pIdx := int(reqCopy[8])
				var delay time.Duration
				switch clientAddr.Port % 4 {
				case 0:
					delay = 10 * time.Millisecond
				case 1:
					if pIdx == 2 {
						return // drop probe #2 (4/5) -> must lose to 5/5
					}
					delay = 10 * time.Millisecond
				case 2:
					delay = 140 * time.Millisecond
				default:
					if pIdx == 1 || pIdx == 3 {
						delay = 150 * time.Millisecond
					} else {
						delay = 10 * time.Millisecond
					}
				}
				time.Sleep(delay)
				pong := make([]byte, 40)
				pong[0] = 0x1C
				copy(pong[1:9], reqCopy[1:9])
				binary.BigEndian.PutUint64(pong[9:17], 0xCAFEBABE12345678)
				copy(pong[17:33], rakNetMagic)
				_, _ = srvConn.WriteToUDP(pong, &clientAddr)
			}()
		}
	}()

	mgr := newECMPManager(nil, Options{IncludeGames: true, GameECMPPinning: true})
	defer mgr.Stop()

	ocr1 := make([]byte, 64)
	ocr1[0] = 0x05
	copy(ocr1[1:17], rakNetMagic)
	ocr1[17] = 11

	results, tested := mgr.probeGameServer(ecmpServerKey{DstIP: "127.0.0.1", DstPort: srvPort}, ProtoRakNet, ocr1)
	defer closeProbeResults(results, -1, -1)

	if tested != ecmpRakNetProbeCandidates {
		t.Fatalf("expected %d RakNet candidates tested, got %d", ecmpRakNetProbeCandidates, tested)
	}
	if len(results) == 0 {
		t.Fatalf("expected surviving RakNet ping candidates, got 0")
	}
	winner := results[0]
	if winner.replies != ecmpRakNetPingCount || winner.sent != ecmpRakNetPingCount {
		t.Fatalf("expected 5/5 winner, got %d/%d", winner.replies, winner.sent)
	}
	if winner.cand.port%4 != 0 || winner.avgMs > 45 {
		t.Fatalf("expected clean flat port%%4==0 <=45ms winner, got port=%d avgMs=%d maxMs=%d scoreMs=%d",
			winner.cand.port, winner.avgMs, winner.maxMs, winner.scoreMs)
	}

	// Verify late KORN 0x1C replies are silently dropped on active game NAT entries
	// while regular game UDP packets continue to be forwarded with DNAT rewriting.
	flow := FlowTuple{SrcPort: 54321, DstIP: "127.0.0.1", DstPort: srvPort}
	mgr.mu.Lock()
	mgr.insertActiveLocked(&activeNATEntry{
		flow:       flow,
		mappedPort: winner.cand.port,
		isGame:     true,
		createdAt:  time.Now(),
	})
	mgr.mu.Unlock()

	buildInPkt := func(payload []byte) []byte {
		pkt := make([]byte, 20+8+len(payload))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], net.IPv4(127, 0, 0, 1).To4())
		copy(pkt[16:20], net.IPv4(192, 168, 0, 100).To4())
		binary.BigEndian.PutUint16(pkt[20:22], srvPort)
		binary.BigEndian.PutUint16(pkt[22:24], winner.cand.port)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
		return pkt
	}

	forwarded := 0
	var lastDstPort uint16
	sendFn := func(out []byte, _ *wdAddress) {
		forwarded++
		lastDstPort = binary.BigEndian.Uint16(out[22:24])
	}
	var dummyAddr wdAddress
	latePong := make([]byte, 40)
	latePong[0] = 0x1C
	binary.BigEndian.PutUint64(latePong[1:9], rakNetProbeMagic|(uint64(winner.cand.slot)<<8)|1)
	copy(latePong[17:33], rakNetMagic)
	mgr.handleInboundPacket(buildInPkt(latePong), &dummyAddr, sendFn)
	if forwarded != 0 {
		t.Fatalf("expected delayed KORN 0x1C pong dropped on active game NAT entry, got forwarded=%d", forwarded)
	}

	gameReply := make([]byte, 32)
	gameReply[0] = 0x06
	copy(gameReply[1:17], rakNetMagic)
	mgr.handleInboundPacket(buildInPkt(gameReply), &dummyAddr, sendFn)
	if forwarded != 1 || lastDstPort != flow.SrcPort {
		t.Fatalf("expected regular game reply forwarded with dstPort=%d, got forwarded=%d dstPort=%d",
			flow.SrcPort, forwarded, lastDstPort)
	}
}

func TestECMPGameQoSCachedPortZeroBufferRebind(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock QoS server: %v", err)
	}
	defer srvConn.Close()
	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n < 8 {
				continue
			}
			reply := make([]byte, 12)
			copy(reply, buf[:min(12, n)])
			_, _ = srvConn.WriteToUDP(reply, addr)
		}
	}()

	mgr := newECMPManager(nil, Options{IncludeGames: true, GameECMPPinning: true})
	defer mgr.Stop()

	payload := []byte("FORTNITE_QOS_TST")
	flowA := FlowTuple{SrcPort: 54001, DstIP: "127.0.0.1", DstPort: srvPort}

	// 1. Cold cache: MUST return immediately (zero buffering!) and warm in background.
	t0 := time.Now()
	if entry, ok := mgr.TryAssignOrWarmGameQoS(flowA, "FortniteClient-Win64-Shipping.exe", payload); ok || entry != nil {
		t.Fatalf("expected cold TryAssignOrWarmGameQoS to return (nil, false), got ok=%v entry=%+v", ok, entry)
	}
	if elapsed := time.Since(t0); elapsed > 15*time.Millisecond {
		t.Fatalf("cold TryAssignOrWarmGameQoS must not block/buffer Packet #1, took %v", elapsed)
	}

	// Wait up to 1.5s for background warmGameQoSPort to populate cache.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		mgr.mu.Lock()
		warmed := mgr.qosEntries["127.0.0.1"] != nil
		mgr.mu.Unlock()
		if warmed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background warmGameQoSPort did not cache a clean port in time")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 2. Warm cache: port A binds immediately to a reserved port in 43000..43127.
	entryA, ok := mgr.TryAssignOrWarmGameQoS(flowA, "FortniteClient-Win64-Shipping.exe", payload)
	if !ok || entryA == nil || !entryA.isQoS || entryA.mappedPort < GameECMPPortMin || entryA.mappedPort > GameECMPPortMax {
		t.Fatalf("expected immediate cached QoS bind for flowA, got ok=%v entry=%+v", ok, entryA)
	}
	if got := mgr.LookupOutbound(flowA); got != entryA {
		t.Fatalf("outSnap did not publish flowA -> entryA")
	}

	// 3. Overlap guard (<250ms): concurrent ephemeral port B must pass untouched.
	flowB := FlowTuple{SrcPort: 54002, DstIP: "127.0.0.1", DstPort: srvPort}
	if entry, ok := mgr.TryAssignOrWarmGameQoS(flowB, "FortniteClient-Win64-Shipping.exe", payload); ok || entry != nil {
		t.Fatalf("expected overlap guard (<250ms) to return (nil, false), got ok=%v entry=%+v", ok, entry)
	}

	// 4. After 260ms: port B reuses the exact same cached mappedPort immediately (0 ms).
	time.Sleep(260 * time.Millisecond)
	entryB, ok := mgr.TryAssignOrWarmGameQoS(flowB, "FortniteClient-Win64-Shipping.exe", payload)
	if !ok || entryB == nil || entryB.mappedPort != entryA.mappedPort || entryB.flow.SrcPort != flowB.SrcPort {
		t.Fatalf("expected flowB to rebind mappedPort=%d, got ok=%v entry=%+v", entryA.mappedPort, ok, entryB)
	}
	if gotOut := mgr.LookupOutbound(flowB); gotOut != entryB {
		t.Fatalf("outSnap did not publish flowB -> entryB")
	}
	inSnap := mgr.inSnap.Load()
	if inSnap == nil || (*inSnap)[natInKey{SrcIP: "127.0.0.1", SrcPort: srvPort, MappedDstPort: entryB.mappedPort}] != entryB {
		t.Fatalf("inSnap did not update to entryB after QoS rebind")
	}
}

func TestFirstReplyRacePromotesFastestAndDropsLosingReplies(t *testing.T) {
	mgr := newECMPManager(nil, Options{IncludeGames: true, GameECMPPinning: true})
	defer mgr.Stop()

	buildRawUDP := func(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
		udpLen := 8 + len(payload)
		totLen := 20 + udpLen
		pkt := make([]byte, totLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], srcIP[:])
		copy(pkt[16:20], dstIP[:])
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
		copy(pkt[28:], payload)
		binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[26:28], udpChecksum(pkt[12:16], pkt[16:20], pkt[20:]))
		return pkt
	}

	origPort := uint16(55891)
	srvIP := [4]byte{128, 116, 5, 33}
	srvPort := uint16(53132)
	flow := FlowTuple{SrcPort: origPort, DstIP: "128.116.5.33", DstPort: srvPort}

	reqPayload := make([]byte, 1200)
	reqPayload[0] = 0xC1
	reqPayload[1] = 0x00
	reqPayload[2] = 0x00
	reqPayload[3] = 0x00
	reqPayload[4] = 0x01
	origPkt := buildRawUDP([4]byte{192, 168, 0, 10}, srvIP, origPort, srvPort, reqPayload)

	if ecmpRobloxRaceCandidates != 16 {
		t.Fatalf("expected ecmpRobloxRaceCandidates == 16, got %d", ecmpRobloxRaceCandidates)
	}
	type sentClone struct {
		srcPort uint16
		repeats int
	}
	sentCh := make(chan sentClone, ecmpRobloxRaceCandidates+4)
	sendFn := func(pkt []byte, addr wdAddress, isGame bool, fakeRepeats int) {
		_, _, sp, _, _, ok := ParseIPv4UDP(pkt)
		if !ok || !isGame {
			return
		}
		sentCh <- sentClone{srcPort: sp, repeats: fakeRepeats}
	}

	if !mgr.StartFirstReplyRaceAndBind(flow, "RobloxPlayerBeta.exe", ProtoRobloxRna, reqPayload, origPkt, wdAddress{}, sendFn) {
		t.Fatalf("StartFirstReplyRaceAndBind returned false")
	}

	seenPorts := make(map[uint16]bool, ecmpRobloxRaceCandidates)
	candPorts := make([]uint16, 0, ecmpRobloxRaceCandidates)
	for i := 0; i < ecmpRobloxRaceCandidates; i++ {
		select {
		case sc := <-sentCh:
			if sc.srcPort < GameECMPPortMin || sc.srcPort > GameECMPPortMax {
				t.Fatalf("clone srcPort %d outside reserved band %d..%d", sc.srcPort, GameECMPPortMin, GameECMPPortMax)
			}
			if seenPorts[sc.srcPort] {
				t.Fatalf("duplicate clone srcPort %d", sc.srcPort)
			}
			if sc.repeats != 1 {
				t.Fatalf("expected 1 lightweight fake per clone, got %d", sc.repeats)
			}
			seenPorts[sc.srcPort] = true
			candPorts = append(candPorts, sc.srcPort)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for race clone #%d", i+1)
		}
	}

	winPort := candPorts[3]
	var delivered [][]byte
	inSend := func(p []byte, _ *wdAddress) {
		cp := make([]byte, len(p))
		copy(cp, p)
		delivered = append(delivered, cp)
	}

	// Candidate #3 replies first (2 burst packets)
	reply1 := buildRawUDP(srvIP, [4]byte{192, 168, 0, 10}, srvPort, winPort, []byte{0xC2, 0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC, 0xDD})
	mgr.handleInboundPacket(reply1, &wdAddress{}, inSend)
	reply2 := buildRawUDP(srvIP, [4]byte{192, 168, 0, 10}, srvPort, winPort, []byte{0xC2, 0x02, 0x02, 0x03, 0x11, 0x22, 0x33, 0x44})
	mgr.handleInboundPacket(reply2, &wdAddress{}, inSend)

	// All remaining losing candidates reply later and MUST be silently dropped
	for i, p := range candPorts {
		if i == 3 {
			continue
		}
		late := buildRawUDP(srvIP, [4]byte{192, 168, 0, 10}, srvPort, p, []byte{0xC2, 0xFF, byte(i), 0x00, 0x00, 0x00, 0x00, 0x00})
		mgr.handleInboundPacket(late, &wdAddress{}, inSend)
	}

	if len(delivered) != 2 {
		t.Fatalf("expected strictly 2 winning packets delivered and %d losing replies dropped, got %d", ecmpRobloxRaceCandidates-1, len(delivered))
	}
	for i, d := range delivered {
		srcIP, dstIP, _, dp, _, ok := ParseIPv4UDP(d)
		if !ok || dp != origPort {
			t.Fatalf("delivered[%d] expected dstPort=%d, got dp=%d ok=%v", i, origPort, dp, ok)
		}
		// Verify RFC 768 UDP checksum matches rewritten header
		ihl := int(d[0]&0x0F) * 4
		gotCS := binary.BigEndian.Uint16(d[ihl+6 : ihl+8])
		zeroed := make([]byte, len(d)-ihl)
		copy(zeroed, d[ihl:])
		zeroed[6], zeroed[7] = 0, 0
		wantCS := udpChecksum(srcIP, dstIP, zeroed)
		if gotCS != wantCS {
			t.Fatalf("delivered[%d] bad UDP checksum: got 0x%04x want 0x%04x", i, gotCS, wantCS)
		}
	}

	entry := mgr.LookupOutbound(flow)
	if entry == nil || entry.mappedPort != winPort {
		t.Fatalf("expected LookupOutbound(%s).mappedPort == %d, got %+v", flow, winPort, entry)
	}
}

func TestFirstReplyRaceTimeoutFallback(t *testing.T) {
	mgr := newECMPManager(nil, Options{IncludeGames: true, GameECMPPinning: true})
	defer mgr.Stop()

	origPort := uint16(55892)
	srvIP := [4]byte{128, 116, 44, 33}
	srvPort := uint16(64914)
	flow := FlowTuple{SrcPort: origPort, DstIP: "128.116.44.33", DstPort: srvPort}

	payload := make([]byte, 1200)
	payload[0] = 0xC5
	origPkt := make([]byte, 28+len(payload))
	origPkt[0] = 0x45
	binary.BigEndian.PutUint16(origPkt[2:4], uint16(len(origPkt)))
	origPkt[8] = 64
	origPkt[9] = 17
	copy(origPkt[12:16], []byte{192, 168, 0, 10})
	copy(origPkt[16:20], srvIP[:])
	binary.BigEndian.PutUint16(origPkt[20:22], origPort)
	binary.BigEndian.PutUint16(origPkt[22:24], srvPort)
	binary.BigEndian.PutUint16(origPkt[24:26], uint16(8+len(payload)))
	copy(origPkt[28:], payload)
	binary.BigEndian.PutUint16(origPkt[10:12], ipv4Checksum(origPkt[:20]))
	binary.BigEndian.PutUint16(origPkt[26:28], udpChecksum(origPkt[12:16], origPkt[16:20], origPkt[20:]))

	var mu sync.Mutex
	var fallbackPkts []struct {
		srcPort uint16
		repeats int
	}
	sendFn := func(pkt []byte, _ wdAddress, isGame bool, fakeRepeats int) {
		if !isGame {
			return
		}
		_, _, sp, _, _, ok := ParseIPv4UDP(pkt)
		if !ok {
			return
		}
		mu.Lock()
		fallbackPkts = append(fallbackPkts, struct {
			srcPort uint16
			repeats int
		}{srcPort: sp, repeats: fakeRepeats})
		mu.Unlock()
	}

	if !mgr.StartFirstReplyRaceAndBind(flow, "RobloxPlayerBeta.exe", ProtoRobloxRna, payload, origPkt, wdAddress{}, sendFn) {
		t.Fatalf("StartFirstReplyRaceAndBind returned false")
	}

	deadline := time.Now().Add(ecmpFirstReplyTimeout + 800*time.Millisecond)
	for {
		mu.Lock()
		foundOrig := false
		for _, item := range fallbackPkts {
			if item.srcPort == origPort && item.repeats == FakesPerHandshakePacket {
				foundOrig = true
				break
			}
		}
		mu.Unlock()
		if foundOrig {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected original packet flushed with %d fakes on timeout", FakesPerHandshakePacket)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if !mgr.IsServerFallback(flow.DstIP, flow.DstPort) {
		t.Fatalf("expected fallback cooldown set after 0/8 race timeout")
	}
}

func TestECMPDiscordStandbyAutoRefreshesWhenStale(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock Discord discovery server: %v", err)
	}
	defer srvConn.Close()
	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n == 74 && buf[0] == 0x00 && buf[1] == 0x01 && buf[2] == 0x00 && buf[3] == 0x46 {
				rsp := make([]byte, 74)
				rsp[0], rsp[1], rsp[2], rsp[3] = 0x00, 0x02, 0x00, 0x46
				copy(rsp[4:8], buf[4:8])
				_, _ = srvConn.WriteToUDP(rsp, addr)
			}
		}
	}()

	// 1. With no active Discord calls, reapStale MUST NOT probe anything.
	mgr := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	defer mgr.Stop()
	srv := ecmpServerKey{DstIP: "127.0.0.1", DstPort: srvPort}
	mgr.reapStale()
	time.Sleep(80 * time.Millisecond)
	mgr.mu.Lock()
	idleStandby := mgr.standby[srv]
	idleAttempts := len(mgr.lastStandbyAttempt)
	mgr.mu.Unlock()
	if idleStandby != nil || idleAttempts != 0 {
		t.Fatalf("expected zero standby probes when no Discord call is active (sb=%+v attempts=%d)", idleStandby, idleAttempts)
	}

	// 2. Active Discord call with stale standby (>60s) MUST auto-refresh in background.
	liveSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen dummy live Discord socket: %v", err)
	}
	defer liveSock.Close()
	livePort := uint16(liveSock.LocalAddr().(*net.UDPAddr).Port)

	oldStandbyConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen old standby socket: %v", err)
	}
	oldStandbyPort := uint16(oldStandbyConn.LocalAddr().(*net.UDPAddr).Port)

	entry := &activeNATEntry{
		flow:       FlowTuple{SrcPort: livePort, DstIP: "127.0.0.1", DstPort: srvPort},
		mappedPort: livePort,
		isGame:     false,
		createdAt:  time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())

	mgr.mu.Lock()
	mgr.active[entry.flow] = entry
	mgr.standby[srv] = &standbyPort{
		port:     oldStandbyPort,
		conn:     oldStandbyConn,
		rttMs:    50,
		probedAt: time.Now().Add(-ecmpStandbyRefreshAge - 5*time.Second),
	}
	mgr.mu.Unlock()

	mgr.reapStale()

	deadline := time.Now().Add(1500 * time.Millisecond)
	var refreshed *standbyPort
	for {
		mgr.mu.Lock()
		sb := mgr.standby[srv]
		if sb != nil && time.Since(sb.probedAt) < 5*time.Second && sb.conn != nil {
			refreshed = sb
			mgr.mu.Unlock()
			break
		}
		mgr.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("expected stale Discord standby port to auto-refresh within 1.5s")
		}
		time.Sleep(15 * time.Millisecond)
	}
	firstRefreshedAt := refreshed.probedAt

	// 3. Rate limit: artificially aging standby.probedAt right away MUST NOT trigger another probe within 60s.
	mgr.mu.Lock()
	mgr.standby[srv].probedAt = time.Now().Add(-ecmpStandbyRefreshAge - 10*time.Second)
	mgr.mu.Unlock()
	mgr.reapStale()
	time.Sleep(120 * time.Millisecond)
	mgr.mu.Lock()
	afterAttempt := mgr.lastStandbyAttempt[srv]
	stillAged := mgr.standby[srv] != nil && time.Since(mgr.standby[srv].probedAt) >= ecmpStandbyRefreshAge
	mgr.mu.Unlock()
	if !stillAged {
		t.Fatalf("expected 60s rate limit to suppress immediate standby re-warm (first=%v lastAttempt=%v)", firstRefreshedAt, afterAttempt)
	}
}

func TestDSCPProbeEndToEndAgainstMockSTUN(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN server: %v", err)
	}
	defer srvConn.Close()
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n >= 20 && buf[0] == 0x00 && buf[1] == 0x01 && binary.BigEndian.Uint32(buf[4:8]) == stunMagicCookie {
				rsp := make([]byte, 20)
				rsp[0], rsp[1] = 0x01, 0x01
				binary.BigEndian.PutUint32(rsp[4:8], stunMagicCookie)
				copy(rsp[8:20], buf[8:20])
				_, _ = srvConn.WriteToUDP(rsp, addr)
			}
		}
	}()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen probe client socket: %v", err)
	}
	defer conn.Close()

	var mu sync.Mutex
	var seenDSCP []uint8
	stopCh := make(chan struct{})
	base, cs4, ef := runDSCPProbeAgainstAddr(conn, srvConn.LocalAddr().(*net.UDPAddr), stopCh, func(val uint8) {
		mu.Lock()
		seenDSCP = append(seenDSCP, val)
		mu.Unlock()
	})
	verdict := evaluateDSCPProbe(base, cs4, ef)
	if verdict.status != "ok" || verdict.voiceDSCP != DSCPVoiceEF || verdict.gameDSCP != DSCPGameCS4 {
		t.Fatalf("expected ok DSCP verdict, got %+v (base=%+v cs4=%+v ef=%+v)", verdict, base, cs4, ef)
	}
	if base.ok != dscpProbeRounds || cs4.ok != dscpProbeRounds || ef.ok != dscpProbeRounds {
		t.Fatalf("expected %d/%d replies per class, got base=%d cs4=%d ef=%d", dscpProbeRounds, dscpProbeRounds, base.ok, cs4.ok, ef.ok)
	}
	wantSeq := []uint8{0, 32, 46, 0, 32, 46, 0, 32, 46, 0} // + deferred reset to 0
	if len(seenDSCP) != len(wantSeq) {
		t.Fatalf("expected DSCP sequence %v, got %v", wantSeq, seenDSCP)
	}
	for i := range wantSeq {
		if seenDSCP[i] != wantSeq[i] {
			t.Fatalf("DSCP sequence[%d]: got %d want %d (full=%v)", i, seenDSCP[i], wantSeq[i], seenDSCP)
		}
	}
}

func TestDiscordInboundSilenceAutoRepunchAndRecovery(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC).UnixNano()
	entry := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 54000, DstIP: "104.29.136.175", DstPort: 19340},
		mappedPort: 58753,
	}

	// 1. Before any inbound packet (lastInSeen == 0), outbound must never trigger re-punch.
	if _, _, ok := entry.noteOutbound(t0 + int64(30*time.Second)); ok {
		t.Fatalf("expected no repunch before first inbound packet")
	}

	// 2. Healthy bidirectional flow (<5s since last inbound) must never trigger re-punch.
	if rec, att := entry.noteInbound(t0); rec || att != 0 {
		t.Fatalf("expected initial inbound not to report recovery, got (%v, %d)", rec, att)
	}
	if _, _, ok := entry.noteOutbound(t0 + int64(4900*time.Millisecond)); ok {
		t.Fatalf("expected no repunch below 5s silence threshold")
	}

	// 3. >=5s inbound silence triggers attempt #1, enforces 3s cooldown, #2 at +3s, #3 at +6s, caps at 3.
	t5 := t0 + int64(5*time.Second)
	att, sil, ok := entry.noteOutbound(t5)
	if !ok || att != 1 || sil != 5 {
		t.Fatalf("expected attempt #1 at 5s silence, got (att=%d, sil=%d, ok=%v)", att, sil, ok)
	}
	if _, _, ok := entry.noteOutbound(t5 + int64(2*time.Second)); ok {
		t.Fatalf("expected 3s cooldown to block retry at +2s")
	}
	att, sil, ok = entry.noteOutbound(t5 + int64(3*time.Second))
	if !ok || att != 2 || sil != 8 {
		t.Fatalf("expected attempt #2 at 8s silence, got (att=%d, sil=%d, ok=%v)", att, sil, ok)
	}
	att, sil, ok = entry.noteOutbound(t5 + int64(6*time.Second))
	if !ok || att != 3 || sil != 11 {
		t.Fatalf("expected attempt #3 at 11s silence, got (att=%d, sil=%d, ok=%v)", att, sil, ok)
	}
	// Emergency attempt #4 fires at >=16s silence (AUD-056 fix) and then caps at 4.
	att, sil, ok = entry.noteOutbound(t5 + int64(15*time.Second))
	if !ok || att != 4 || sil != 20 {
		t.Fatalf("expected emergency attempt #4 at 20s silence, got (att=%d, sil=%d, ok=%v)", att, sil, ok)
	}
	if _, _, ok := entry.noteOutbound(t5 + int64(25*time.Second)); ok {
		t.Fatalf("expected repunch cap at %d attempts (3 normal + 1 emergency)", discordRepunchMaxAttempts+1)
	}

	// 4. Inbound recovery returns (true, 4) and resets state so a future stall triggers #1 again.
	tRec := t5 + int64(36*time.Second)
	if rec, prev := entry.noteInbound(tRec); !rec || prev != 4 {
		t.Fatalf("expected recovery (true, 4), got (%v, %d)", rec, prev)
	}
	tRec2 := tRec + int64(100*time.Millisecond)
	if rec, prev := entry.noteInbound(tRec2); rec || prev != 0 {
		t.Fatalf("expected subsequent inbound not to re-report recovery, got (%v, %d)", rec, prev)
	}
	att, sil, ok = entry.noteOutbound(tRec2 + int64(6*time.Second))
	if !ok || att != 1 || sil != 6 {
		t.Fatalf("expected attempt #1 after reset on new 6s stall, got (att=%d, sil=%d, ok=%v)", att, sil, ok)
	}

	// 5. Game entries (isGame == true) must never trigger Discord recovery re-punch.
	gameEntry := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 55000, DstIP: "128.116.5.33", DstPort: 53132},
		mappedPort: 43010,
		isGame:     true,
	}
	gameEntry.noteInbound(t0)
	if _, _, ok := gameEntry.noteOutbound(t0 + int64(60*time.Second)); ok {
		t.Fatalf("expected game NAT entry never to trigger Discord repunch")
	}
}

func TestDiscordProbeDedupeAndConcurrencyCap(t *testing.T) {
	m := &ecmpManager{
		pending:        make(map[FlowTuple]*pendingFlow),
		probingDiscord: make(map[ecmpServerKey]bool),
		pendingWaiters: make(map[ecmpServerKey][]FlowTuple),
		stopCh:         make(chan struct{}),
	}
	close(m.stopCh)

	m.stopped = false
	m.mu.Lock()
	srv1 := ecmpServerKey{DstIP: "198.51.100.1", DstPort: 19301}
	m.probingDiscord[srv1] = true
	m.activeDiscordProbes = 1
	m.mu.Unlock()

	// Sibling sockets targeting srv1 queue as waiters (no 2nd probe spawned!) up to maxDiscordWaitersPerServer.
	for i := 0; i < maxDiscordWaitersPerServer; i++ {
		if !m.StartProbeAndBind(FlowTuple{SrcPort: uint16(50001 + i), DstIP: srv1.DstIP, DstPort: srv1.DstPort}, "discord.exe", []byte{1, 2, 3}, wdAddress{}, nil) {
			t.Fatalf("expected waiter #%d for in-flight Discord server to be queued", i+1)
		}
	}
	m.mu.Lock()
	if m.activeDiscordProbes != 1 {
		m.mu.Unlock()
		t.Fatalf("expected activeDiscordProbes to stay 1 (zero duplicate probe), got %d", m.activeDiscordProbes)
	}
	m.mu.Unlock()

	// Exceeding maxDiscordWaitersPerServer must be rejected cleanly.
	if m.StartProbeAndBind(FlowTuple{SrcPort: uint16(50001 + maxDiscordWaitersPerServer), DstIP: srv1.DstIP, DstPort: srv1.DstPort}, "discord.exe", []byte{1, 2, 3}, wdAddress{}, nil) {
		t.Fatalf("expected waiter beyond maxDiscordWaitersPerServer=%d to be rejected", maxDiscordWaitersPerServer)
	}

	m.mu.Lock()
	m.activeDiscordProbes = maxConcurrentDiscordProbes
	m.mu.Unlock()

	srv2 := ecmpServerKey{DstIP: "198.51.100.2", DstPort: 19302}
	if m.StartProbeAndBind(FlowTuple{SrcPort: 50099, DstIP: srv2.DstIP, DstPort: srv2.DstPort}, "discord.exe", []byte{1, 2, 3}, wdAddress{}, nil) {
		t.Fatalf("expected probe beyond maxConcurrentDiscordProbes=%d to be rejected", maxConcurrentDiscordProbes)
	}
}

func TestDiscordECMPWaitersAssignDistinctCleanPortsAndNoPendingGap(t *testing.T) {
	srv := ecmpServerKey{DstIP: "127.0.0.1", DstPort: 19311}
	flow1 := FlowTuple{SrcPort: 58580, DstIP: srv.DstIP, DstPort: srv.DstPort}
	flow2 := FlowTuple{SrcPort: 58581, DstIP: srv.DstIP, DstPort: srv.DstPort}

	makeCand := func(t *testing.T) (*net.UDPConn, uint16) {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		return c, uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	c1, p1 := makeCand(t)
	c2, p2 := makeCand(t)
	c3, p3 := makeCand(t)

	m := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	// Simulate an active static inbound handle without opening WinDivert; clear before Stop().
	m.inMu.Lock()
	m.inHandle = 1
	m.inMu.Unlock()
	defer func() {
		m.inMu.Lock()
		m.inHandle = 0
		m.inMu.Unlock()
		m.Stop()
	}()

	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	var probeCalls int
	var probeMu sync.Mutex
	m.probeServerHook = func(gotSrv ecmpServerKey) ([]probeResult, int) {
		probeMu.Lock()
		probeCalls++
		probeMu.Unlock()
		close(probeStarted)
		<-releaseProbe
		return []probeResult{
			{cand: &probeCandidate{port: p1, conn: c1}, replies: ecmpDiscordProbeCount, avgMs: 22, scoreMs: 22},
			{cand: &probeCandidate{port: p2, conn: c2}, replies: ecmpDiscordProbeCount, avgMs: 25, scoreMs: 25},
			{cand: &probeCandidate{port: p3, conn: c3}, replies: ecmpDiscordProbeCount, avgMs: 27, scoreMs: 27},
		}, ecmpDiscordProbeCandidates
	}

	var sentMu sync.Mutex
	var flushed []uint16
	recordSend := func(pkt []byte, addr wdAddress, isGame bool, fakeRepeats int) {
		if len(pkt) >= 22 {
			sp := binary.BigEndian.Uint16(pkt[20:22])
			sentMu.Lock()
			flushed = append(flushed, sp)
			sentMu.Unlock()
		}
	}
	makeDummyIPv4UDP := func(sp uint16) []byte {
		pkt := make([]byte, 28)
		pkt[0] = 0x45
		pkt[9] = 17
		binary.BigEndian.PutUint16(pkt[20:22], sp)
		binary.BigEndian.PutUint16(pkt[22:24], srv.DstPort)
		return pkt
	}

	if !m.StartProbeAndBind(flow1, "discord_media.exe", makeDummyIPv4UDP(flow1.SrcPort), wdAddress{}, recordSend) {
		t.Fatalf("flow1 StartProbeAndBind returned false")
	}
	<-probeStarted
	if !m.StartProbeAndBind(flow2, "discord_media.exe", makeDummyIPv4UDP(flow2.SrcPort), wdAddress{}, recordSend) {
		t.Fatalf("flow2 waiter StartProbeAndBind returned false")
	}
	// Extra packet buffered during in-flight probe must stay buffered cleanly in pending until promotion.
	if !m.BufferIfPending(flow2, makeDummyIPv4UDP(flow2.SrcPort), wdAddress{}) {
		t.Fatalf("expected second packet for waiter flow2 to buffer while pending")
	}

	close(releaseProbe)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		e1 := m.LookupOutbound(flow1)
		e2 := m.LookupOutbound(flow2)
		if e1 != nil && e2 != nil {
			if e1.mappedPort == e2.mappedPort {
				t.Fatalf("flow1 and flow2 received identical mapped port %d", e1.mappedPort)
			}
			probeMu.Lock()
			calls := probeCalls
			probeMu.Unlock()
			if calls != 1 {
				t.Fatalf("expected exactly 1 probe call for sibling sockets, got %d", calls)
			}
			sentMu.Lock()
			gotCount := len(flushed)
			sentMu.Unlock()
			if gotCount != 3 {
				t.Fatalf("expected 3 flushed packets (1 for flow1 + 2 for flow2), got %d (%v)", gotCount, flushed)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for both flow1 and flow2 ECMP mappings (e1=%v e2=%v)", m.LookupOutbound(flow1) != nil, m.LookupOutbound(flow2) != nil)
}

func TestECMPInboundLoopExitClearsHandle(t *testing.T) {
	m := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	defer m.Stop()

	done := make(chan struct{})
	m.inMu.Lock()
	m.inHandle = syscall.Handle(99)
	m.inDone = done
	m.inMu.Unlock()
	m.api = nil
	m.wg.Add(1)

	go m.runInboundLoop(syscall.Handle(99), done)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for runInboundLoop to exit with nil api")
	}

	if m.Available() {
		t.Fatalf("expected Available() == false after runInboundLoop exit")
	}
	m.inMu.Lock()
	gotHandle := m.inHandle
	m.inMu.Unlock()
	if gotHandle != syscall.InvalidHandle {
		t.Fatalf("expected inHandle == InvalidHandle (%d), got %d", syscall.InvalidHandle, gotHandle)
	}
}

func TestOpenWinDivertWithRetryRecoversFromDisabledAndTransient(t *testing.T) {
	// 1. ERROR_SERVICE_DISABLED (1058) calls repairDisabledFn once and succeeds on attempt 2.
	attempts1 := 0
	repairs1 := 0
	sleeps1 := 0
	h1, err1 := openWinDivertWithRetry(
		func() (syscall.Handle, error) {
			attempts1++
			if attempts1 == 1 {
				return syscall.InvalidHandle, syscall.Errno(1058)
			}
			return syscall.Handle(7), nil
		},
		func() { repairs1++ },
		func(time.Duration) { sleeps1++ },
	)
	if err1 != nil || h1 != 7 || attempts1 != 2 || repairs1 != 1 || sleeps1 != 1 {
		t.Fatalf("case 1058 failed: h=%d err=%v attempts=%d repairs=%d sleeps=%d", h1, err1, attempts1, repairs1, sleeps1)
	}

	// 2. ERROR_SERVICE_MARKED_FOR_DELETE (1072) retries up to attempt 3 without repairDisabledFn.
	attempts2 := 0
	repairs2 := 0
	h2, err2 := openWinDivertWithRetry(
		func() (syscall.Handle, error) {
			attempts2++
			if attempts2 < 3 {
				return syscall.InvalidHandle, syscall.Errno(1072)
			}
			return syscall.Handle(11), nil
		},
		func() { repairs2++ },
		func(time.Duration) {},
	)
	if err2 != nil || h2 != 11 || attempts2 != 3 || repairs2 != 0 {
		t.Fatalf("case 1072 failed: h=%d err=%v attempts=%d repairs=%d", h2, err2, attempts2, repairs2)
	}

	// 3. Non-retryable ERROR_INVALID_PARAMETER (87) fails immediately on attempt 1.
	attempts3 := 0
	repairs3 := 0
	_, err3 := openWinDivertWithRetry(
		func() (syscall.Handle, error) {
			attempts3++
			return syscall.InvalidHandle, syscall.Errno(87)
		},
		func() { repairs3++ },
		func(time.Duration) {},
	)
	if err3 == nil || attempts3 != 1 || repairs3 != 0 {
		t.Fatalf("case 87 failed: err=%v attempts=%d repairs=%d", err3, attempts3, repairs3)
	}
}

func TestDiscordProbeSSRCBitPackingNoCollision(t *testing.T) {
	seen := make(map[uint32]bool, ecmpDiscordProbeCandidates*ecmpDiscordProbeCount)
	for i := 0; i < ecmpDiscordProbeCandidates; i++ {
		slot := uint8(i & 0x1F)
		for p := 0; p < ecmpDiscordProbeCount; p++ {
			ssrc := discordProbeSSRC(slot, p)
			if (ssrc & ecmpProbeSSRCMask) != ecmpProbeSSRCMagic {
				t.Fatalf("slot=%d probe=%d ssrc=0x%08x escaped KOR\\0 mask", slot, p, ssrc)
			}
			if seen[ssrc] {
				t.Fatalf("collision detected for slot=%d probe=%d ssrc=0x%08x", slot, p, ssrc)
			}
			seen[ssrc] = true
		}
	}
	want := ecmpDiscordProbeCandidates * ecmpDiscordProbeCount
	if len(seen) != want {
		t.Fatalf("expected %d unique SSRCs, got %d", want, len(seen))
	}
}

func TestECMPStandbyWarmRejectsLossyAndSlowAndRetriesBounded(t *testing.T) {
	makeCand := func(t *testing.T) (*net.UDPConn, uint16) {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		return c, uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}

	// Subcase A: attempt 1 lossy (4/5), attempt 2 slow (110ms vs active 23ms), attempt 3 clean (5/5, 25ms).
	m := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	m.standbyRetryDelay = 15 * time.Millisecond
	defer m.Stop()

	srv := ecmpServerKey{DstIP: "127.0.0.1", DstPort: 19333}
	activeEntry := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 59001, DstIP: srv.DstIP, DstPort: srv.DstPort},
		mappedPort: 59001,
		probeRTTMs: 23,
		createdAt:  time.Now(),
	}
	activeEntry.lastSeen.Store(time.Now().UnixNano())
	m.mu.Lock()
	m.active[activeEntry.flow] = activeEntry
	m.mu.Unlock()

	c1, p1 := makeCand(t)
	c2, p2 := makeCand(t)
	c3, p3 := makeCand(t)

	var mu sync.Mutex
	calls := 0
	m.probeServerHook = func(got ecmpServerKey) ([]probeResult, int) {
		mu.Lock()
		calls++
		attempt := calls
		mu.Unlock()
		switch attempt {
		case 1:
			return []probeResult{{cand: &probeCandidate{port: p1, conn: c1}, replies: ecmpDiscordProbeCount - 1, avgMs: 22, scoreMs: 22}}, ecmpDiscordProbeCandidates
		case 2:
			return []probeResult{{cand: &probeCandidate{port: p2, conn: c2}, replies: ecmpDiscordProbeCount, avgMs: 110, scoreMs: 110}}, ecmpDiscordProbeCandidates
		default:
			return []probeResult{{cand: &probeCandidate{port: p3, conn: c3}, replies: ecmpDiscordProbeCount, avgMs: 25, scoreMs: 25}}, ecmpDiscordProbeCandidates
		}
	}

	m.scheduleStandbyWarm(srv, 0)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		sb := m.standby[srv]
		m.mu.Unlock()
		if sb != nil {
			if sb.port != p3 || sb.rttMs != 25 {
				t.Fatalf("expected clean attempt #3 port=%d (25ms), got port=%d (%dms)", p3, sb.port, sb.rttMs)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 3 {
		t.Fatalf("expected 3 probe attempts, got %d", gotCalls)
	}

	// Subcase B: all 3 attempts lossy (4/5) -> preserve existing healthy standby & stop after max attempts.
	m2 := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	m2.standbyRetryDelay = 15 * time.Millisecond
	defer m2.Stop()

	oldConn, oldPort := makeCand(t)
	activeEntry2 := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 59002, DstIP: srv.DstIP, DstPort: srv.DstPort},
		mappedPort: 59002,
		probeRTTMs: 24,
		createdAt:  time.Now(),
	}
	activeEntry2.lastSeen.Store(time.Now().UnixNano())
	m2.mu.Lock()
	m2.active[activeEntry2.flow] = activeEntry2
	m2.standby[srv] = &standbyPort{port: oldPort, conn: oldConn, rttMs: 24, probedAt: time.Now()}
	m2.mu.Unlock()

	var mu2 sync.Mutex
	calls2 := 0
	m2.probeServerHook = func(got ecmpServerKey) ([]probeResult, int) {
		mu2.Lock()
		calls2++
		mu2.Unlock()
		lc, lp := makeCand(t)
		return []probeResult{{cand: &probeCandidate{port: lp, conn: lc}, replies: ecmpDiscordProbeCount - 1, avgMs: 20, scoreMs: 20}}, ecmpDiscordProbeCandidates
	}

	m2.scheduleStandbyWarm(srv, 0)
	deadline2 := time.Now().Add(time.Second)
	for time.Now().Before(deadline2) {
		m2.mu.Lock()
		warming := m2.warming[srv]
		m2.mu.Unlock()
		if !warming {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond)

	mu2.Lock()
	gotCalls2 := calls2
	mu2.Unlock()
	if gotCalls2 != ecmpStandbyWarmMaxAttempts {
		t.Fatalf("expected bounded %d attempts, got %d", ecmpStandbyWarmMaxAttempts, gotCalls2)
	}
	m2.mu.Lock()
	keptSB := m2.standby[srv]
	m2.mu.Unlock()
	if keptSB == nil || keptSB.port != oldPort {
		t.Fatalf("expected existing healthy standby port=%d preserved, got %+v", oldPort, keptSB)
	}
}

func TestECMPInvalidateAndWarmStandbyEvictsOldAndRefreshes(t *testing.T) {
	makeCand := func(t *testing.T) (*net.UDPConn, uint16) {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		return c, uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}

	m := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	m.standbyRetryDelay = 15 * time.Millisecond
	defer m.Stop()

	srv := ecmpServerKey{DstIP: "127.0.0.1", DstPort: 19344}
	oldConn, oldPort := makeCand(t)
	newConn, newPort := makeCand(t)

	entry := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 59010, DstIP: srv.DstIP, DstPort: srv.DstPort},
		mappedPort: 59010,
		probeRTTMs: 24,
		createdAt:  time.Now(),
	}
	entry.lastSeen.Store(time.Now().UnixNano())

	m.mu.Lock()
	m.active[entry.flow] = entry
	m.standby[srv] = &standbyPort{port: oldPort, conn: oldConn, rttMs: 90, probedAt: time.Now()}
	m.lastStandbyAttempt[srv] = time.Now()
	m.mu.Unlock()

	m.probeServerHook = func(got ecmpServerKey) ([]probeResult, int) {
		return []probeResult{{cand: &probeCandidate{port: newPort, conn: newConn}, replies: ecmpDiscordProbeCount, avgMs: 24, scoreMs: 24}}, ecmpDiscordProbeCandidates
	}

	m.InvalidateAndWarmStandby(srv)

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		sb := m.standby[srv]
		m.mu.Unlock()
		if sb != nil && sb.port == newPort {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	m.mu.Lock()
	sb := m.standby[srv]
	m.mu.Unlock()
	t.Fatalf("expected standby refreshed to port=%d even with recent lastStandbyAttempt, got %+v", newPort, sb)
}

func TestECMPRotateFlowToStandbyLiveFailoverAndEmergencyWarm(t *testing.T) {
	makeCand := func(t *testing.T) (*net.UDPConn, uint16) {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("ListenUDP: %v", err)
		}
		return c, uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}

	// Subtest A: Live atomic failover replaces activeNATEntry without mutating old entry,
	// disables DSCP, updates inSnap/outSnap atomically, closes oldConn, and rejects empty/expired standby.
	m := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	m.standbyRetryDelay = 15 * time.Millisecond
	defer m.Stop()

	srv := ecmpServerKey{DstIP: "127.0.0.1", DstPort: 19326}
	oldConn, oldPort := makeCand(t)
	newConn, newPort := makeCand(t)
	replenishConn, replenishPort := makeCand(t)

	m.probeServerHook = func(got ecmpServerKey) ([]probeResult, int) {
		return []probeResult{{cand: &probeCandidate{port: replenishPort, conn: replenishConn}, replies: ecmpDiscordProbeCount, avgMs: 29, scoreMs: 29}}, ecmpDiscordProbeCandidates
	}

	flow := FlowTuple{SrcPort: 59120, DstIP: srv.DstIP, DstPort: srv.DstPort}
	t0 := time.Now().Add(-8 * time.Second).UnixNano()
	oldEntry := &activeNATEntry{
		flow:        flow,
		mappedPort:  oldPort,
		reserveConn: oldConn,
		probeRTTMs:  24,
		createdAt:   time.Now().Add(-20 * time.Minute),
	}
	oldEntry.lastSeen.Store(time.Now().UnixNano())
	oldEntry.lastInSeen.Store(t0)
	oldEntry.repunchCount.Store(2)

	m.mu.Lock()
	m.active[flow] = oldEntry
	m.publishSnapshotsLocked()
	// Empty standby must fail cleanly without disturbing active flow.
	m.mu.Unlock()
	if got, p, ok := m.RotateFlowToStandby(flow); ok || got != nil || p != 0 {
		t.Fatalf("expected RotateFlowToStandby false on empty standby, got (%v, %d, %v)", got, p, ok)
	}

	// Expired standby must fail cleanly.
	expConn, expPort := makeCand(t)
	defer expConn.Close()
	m.mu.Lock()
	m.standby[srv] = &standbyPort{port: expPort, conn: expConn, rttMs: 25, probedAt: time.Now().Add(-ecmpStandbyTTL - time.Second)}
	m.mu.Unlock()
	if got, p, ok := m.RotateFlowToStandby(flow); ok || got != nil || p != 0 {
		t.Fatalf("expected RotateFlowToStandby false on expired standby, got (%v, %d, %v)", got, p, ok)
	}

	// Fresh standby triggers atomic failover.
	m.mu.Lock()
	m.standby[srv] = &standbyPort{port: newPort, conn: newConn, rttMs: 27, probedAt: time.Now()}
	m.mu.Unlock()

	rotated, gotOldPort, ok := m.RotateFlowToStandby(flow)
	if !ok || rotated == nil || gotOldPort != oldPort {
		t.Fatalf("expected RotateFlowToStandby success oldPort=%d, got ok=%v oldPort=%d", oldPort, ok, gotOldPort)
	}
	if rotated == oldEntry || oldEntry.mappedPort != oldPort {
		t.Fatalf("RotateFlowToStandby must allocate new immutable entry without mutating old entry")
	}
	if rotated.mappedPort != newPort || rotated.probeRTTMs != 27 || !rotated.dscpDisabled.Load() {
		t.Fatalf("unexpected rotated entry: mapped=%d rtt=%d dscpDisabled=%v", rotated.mappedPort, rotated.probeRTTMs, rotated.dscpDisabled.Load())
	}
	if cur := m.LookupOutbound(flow); cur != rotated {
		t.Fatalf("LookupOutbound did not return rotated entry")
	}

	// Verify oldConn was closed outside m.mu.
	if _, err := oldConn.WriteToUDP([]byte{0x00}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(srv.DstPort)}); err == nil {
		t.Fatalf("expected oldConn closed after RotateFlowToStandby")
	}

	// Verify inSnap dropped oldPort and routes newPort -> flow.SrcPort while clearing repunchCount.
	inMap := m.inSnap.Load()
	if inMap == nil || (*inMap)[natInKey{SrcIP: srv.DstIP, SrcPort: srv.DstPort, MappedDstPort: oldPort}] != nil {
		t.Fatalf("expected oldPort %d removed from inSnap", oldPort)
	}
	inPkt := make([]byte, 20+8+16)
	inPkt[0] = 0x45
	binary.BigEndian.PutUint16(inPkt[2:4], uint16(len(inPkt)))
	inPkt[8] = 64
	inPkt[9] = 17
	copy(inPkt[12:16], net.IPv4(127, 0, 0, 1).To4())
	copy(inPkt[16:20], net.IPv4(192, 168, 0, 100).To4())
	binary.BigEndian.PutUint16(inPkt[20:22], srv.DstPort)
	binary.BigEndian.PutUint16(inPkt[22:24], newPort)
	binary.BigEndian.PutUint16(inPkt[24:26], uint16(8+16))
	inPkt[28] = 0x80 // RTP voice packet

	var dummy wdAddress
	forwarded := false
	var gotDst uint16
	m.handleInboundPacket(inPkt, &dummy, func(out []byte, _ *wdAddress) {
		forwarded = true
		gotDst = binary.BigEndian.Uint16(out[22:24])
	})
	if !forwarded || gotDst != flow.SrcPort {
		t.Fatalf("expected inbound packet on newPort %d forwarded to %d, got forwarded=%v dst=%d", newPort, flow.SrcPort, forwarded, gotDst)
	}
	if rc := rotated.repunchCount.Load(); rc != 0 {
		t.Fatalf("expected repunchCount cleared after inbound packet on rotated port, got %d", rc)
	}

	// Subtest B: Emergency warm accepts 5/5 port even when ISP base RTT drifted (+68ms > +35ms cap).
	m2 := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	m2.standbyRetryDelay = 15 * time.Millisecond
	defer m2.Stop()

	srv2 := ecmpServerKey{DstIP: "127.0.0.1", DstPort: 19335}
	driftConn, driftPort := makeCand(t)
	active2 := &activeNATEntry{
		flow:       FlowTuple{SrcPort: 59121, DstIP: srv2.DstIP, DstPort: srv2.DstPort},
		mappedPort: 59121,
		probeRTTMs: 24,
		createdAt:  time.Now(),
	}
	active2.lastSeen.Store(time.Now().UnixNano())
	m2.mu.Lock()
	m2.active[active2.flow] = active2
	m2.mu.Unlock()

	calls := 0
	var callsMu sync.Mutex
	m2.probeServerHook = func(got ecmpServerKey) ([]probeResult, int) {
		callsMu.Lock()
		calls++
		callsMu.Unlock()
		return []probeResult{{cand: &probeCandidate{port: driftPort, conn: driftConn}, replies: ecmpDiscordProbeCount, avgMs: 92, scoreMs: 92}}, ecmpDiscordProbeCandidates
	}

	m2.InvalidateAndWarmStandby(srv2)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		m2.mu.Lock()
		sb := m2.standby[srv2]
		m2.mu.Unlock()
		if sb != nil && sb.port == driftPort {
			callsMu.Lock()
			gotCalls := calls
			callsMu.Unlock()
			if gotCalls != 1 {
				t.Fatalf("expected emergency warm to accept 92ms 5/5 on attempt #1, got %d attempts", gotCalls)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("emergency warm failed to accept 92ms 5/5 port under ISP RTT drift")
}

func TestSelectCleanSTUNSocketPicksFastZeroLossPort(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN server: %v", err)
	}
	defer srvConn.Close()
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	var reqMu sync.Mutex
	seenByPort := make(map[int]int)
	go func() {
		buf := make([]byte, 512)
		for {
			_ = srvConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, addr, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				select {
				case <-stopSrv:
					return
				default:
					continue
				}
			}
			if n < 20 || buf[0] != 0x00 || buf[1] != 0x01 || binary.BigEndian.Uint32(buf[4:8]) != stunMagicCookie {
				continue
			}
			pktCopy := append([]byte(nil), buf[:n]...)
			clientAddr := *addr
			reqMu.Lock()
			seenByPort[clientAddr.Port]++
			idx := seenByPort[clientAddr.Port]
			reqMu.Unlock()

			go func(probeNum int) {
				if clientAddr.Port%4 != 0 {
					if clientAddr.Port%2 == 1 && probeNum == 2 {
						return // drop packet #2
					}
					time.Sleep(150 * time.Millisecond)
				} else {
					time.Sleep(10 * time.Millisecond)
				}
				rsp := make([]byte, 20)
				rsp[0], rsp[1] = 0x01, 0x01
				binary.BigEndian.PutUint32(rsp[4:8], stunMagicCookie)
				copy(rsp[8:20], pktCopy[8:20])
				_, _ = srvConn.WriteToUDP(rsp, &clientAddr)
			}(idx)
		}
	}()

	stopCh := make(chan struct{})
	conn, avgMs := selectCleanSTUNSocket(srvConn.LocalAddr().(*net.UDPAddr), 0, stopCh)
	if conn == nil {
		t.Fatalf("expected non-nil winning STUN socket")
	}
	defer conn.Close()

	winPort := conn.LocalAddr().(*net.UDPAddr).Port
	if winPort%4 != 0 {
		t.Fatalf("expected fast clean port %% 4 == 0, got port=%d (avgMs=%d)", winPort, avgMs)
	}
	if avgMs <= 0 || avgMs > 60 {
		t.Fatalf("expected avgMs in 1..60, got %d (port=%d)", avgMs, winPort)
	}
}
