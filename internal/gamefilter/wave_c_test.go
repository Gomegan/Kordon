package gamefilter

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

func TestWaveCFilterAndFatalInboundCleanup(t *testing.T) {
	// 1. ParseIPv4UDP rejects fragmented IPv4 packets (MF flag or offset) and truncated udpLen
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[9] = 17
	binary.BigEndian.PutUint16(pkt[20:22], 50000)
	binary.BigEndian.PutUint16(pkt[22:24], 19300)
	binary.BigEndian.PutUint16(pkt[24:26], 20)
	if _, _, _, _, _, ok := ParseIPv4UDP(pkt); !ok {
		t.Fatalf("expected valid unfragmented IPv4 UDP packet to parse")
	}
	frag := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint16(frag[6:8], 0x2000) // MF=1
	if _, _, _, _, _, ok := ParseIPv4UDP(frag); ok {
		t.Errorf("ParseIPv4UDP accepted fragmented IPv4 packet")
	}
	badUDPLen := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint16(badUDPLen[24:26], 30) // exceeds IP total length
	if _, _, _, _, _, ok := ParseIPv4UDP(badUDPLen); ok {
		t.Errorf("ParseIPv4UDP accepted truncated udpLen")
	}

	// 2. CalcChecksumsWithDLL handles empty slice without panicking
	if err := CalcChecksumsWithDLL("nonexistent.dll", nil); err == nil {
		t.Errorf("expected error on empty packet in CalcChecksumsWithDLL")
	}

	// 3. clearAllMappingsOnFatalInbound clears active, qos, and race snapshots
	mgr := newECMPManager(nil, Options{IncludeDiscordVoice: true, DiscordECMPPinning: true})
	defer mgr.Stop()
	fl := FlowTuple{SrcPort: 54321, DstIP: "104.29.136.175", DstPort: 19300}
	ent := &activeNATEntry{flow: fl, mappedPort: 54322}
	mgr.mu.Lock()
	mgr.active[fl] = ent
	mgr.qosEntries["1.2.3.4"] = ent
	mgr.publishSnapshotsLocked()
	mgr.mu.Unlock()
	mgr.clearAllMappingsOnFatalInbound()
	if got := mgr.LookupOutbound(fl); got != nil {
		t.Errorf("expected active mapping cleared on fatal inbound exit, got %+v", got)
	}
}

func TestAdvReviewRegressionsGameFilter(t *testing.T) {
	// Fix #1: OwnerExeFresh refreshes immediately for a new distinct port even right after a miss,
	// while rate-limiting repeated misses for the same unknown port to 50ms.
	res := newPortOwnerResolver()
	_ = res.OwnerExe(65001)
	_ = res.OwnerExeFresh(65002)
	res.mu.Lock()
	firstPort := res.lastFreshPort
	firstAt := res.lastFreshAt
	res.mu.Unlock()
	if firstPort != 65002 || firstAt.IsZero() {
		t.Fatalf("expected OwnerExeFresh(65002) to refresh immediately, got port=%d at=%v", firstPort, firstAt)
	}
	_ = res.OwnerExeFresh(65002)
	res.mu.Lock()
	sameAt := res.lastFreshAt
	res.mu.Unlock()
	if !sameAt.Equal(firstAt) {
		t.Errorf("expected repeated OwnerExeFresh(65002) within 50ms to be rate-limited")
	}
	_ = res.OwnerExeFresh(65003)
	res.mu.Lock()
	secondPort := res.lastFreshPort
	res.mu.Unlock()
	if secondPort != 65003 {
		t.Errorf("expected OwnerExeFresh(65003) for distinct sibling port to refresh immediately, got %d", secondPort)
	}

	// Fix #6: concurrent SetDSCPQoS toggles + session DSCP generation reset/cancel must be race-free.
	eng := NewEngine()
	sess := &engineSession{dscpStopCh: make(chan struct{})}
	eng.mu.Lock()
	eng.session = sess
	eng.running = true
	eng.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				eng.SetDSCPQoS(j%2 == 0)
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ch, gen := sess.resetDSCPProbe()
				if ch != nil {
					_ = sess.isCurrentDSCPGen(gen)
				}
				sess.cancelDSCPProbe()
			}
		}()
	}
	wg.Wait()
	sess.stopping.Store(true)
	sess.cancelDSCPProbe()
	if ch, _ := sess.resetDSCPProbe(); ch != nil {
		t.Errorf("expected resetDSCPProbe to return nil after session stopping")
	}

	// Fix #7: emergency silence (>=16s) with repunchCount=0 still enforces cooldown between attempts #1/#2/#3,
	// while permitting the 4th emergency slot after cooldown.
	ent := &activeNATEntry{}
	base := time.Unix(1000, 0).UnixNano()
	ent.lastInSeen.Store(base)
	t1 := base + int64(18*time.Second)
	a1, _, ok1 := ent.noteOutbound(t1)
	if !ok1 || a1 != 1 {
		t.Fatalf("expected attempt 1, got ok=%v a=%d", ok1, a1)
	}
	if _, _, okFast := ent.noteOutbound(t1 + int64(20*time.Millisecond)); okFast {
		t.Fatalf("expected cooldown to block immediate burst attempt 2 during emergency silence")
	}
	t2 := t1 + int64(discordRepunchCooldown+10*time.Millisecond)
	a2, _, ok2 := ent.noteOutbound(t2)
	if !ok2 || a2 != 2 {
		t.Fatalf("expected attempt 2 after cooldown, got ok=%v a=%d", ok2, a2)
	}
	t3 := t2 + int64(discordRepunchCooldown+10*time.Millisecond)
	a3, _, ok3 := ent.noteOutbound(t3)
	if !ok3 || a3 != 3 {
		t.Fatalf("expected attempt 3 after cooldown, got ok=%v a=%d", ok3, a3)
	}
	t4 := t3 + int64(1100*time.Millisecond)
	a4, _, ok4 := ent.noteOutbound(t4)
	if !ok4 || a4 != 4 {
		t.Fatalf("expected 4th emergency attempt after 1s, got ok=%v a=%d", ok4, a4)
	}
	if _, _, ok5 := ent.noteOutbound(t4 + int64(5*time.Second)); ok5 {
		t.Fatalf("expected cap at 4 attempts")
	}
}
