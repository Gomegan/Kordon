//go:build windows

package gamefilter

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"log"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/netif"
)

const (
	dscpProbeRounds              = 3
	dscpProbeReadTimeout         = 400 * time.Millisecond
	dscpCleanPortCandidates      = 8
	dscpCleanPortProbes          = 2
	dscpCleanPortSpacing         = 25 * time.Millisecond
	dscpCleanPortTimeout         = 320 * time.Millisecond
	dscpCleanPortFastThresholdMs = 60
)

type stunCandResult struct {
	conn    *net.UDPConn
	replies int
	avgMs   int64
}

// selectCleanSTUNSocket probes up to dscpCleanPortCandidates local UDPv4 sockets in parallel with
// plain (DSCP=0) STUN Binding Requests so the subsequent A/B/C DSCP check does not start on a
// congested/lossy ECMP branch. Caller owns closing the returned socket when non-nil.
func selectCleanSTUNSocket(remote *net.UDPAddr, boundIfIndex uint32, stopCh <-chan struct{}) (*net.UDPConn, int64) {
	if remote == nil {
		return nil, 0
	}
	cands := make([]*net.UDPConn, 0, dscpCleanPortCandidates)
	for i := 0; i < dscpCleanPortCandidates; i++ {
		conn, err := netif.ListenBoundUDP4(0, boundIfIndex)
		if err != nil {
			continue
		}
		cands = append(cands, conn)
	}
	if len(cands) == 0 {
		return nil, 0
	}

	resCh := make(chan stunCandResult, len(cands))
	hardDeadline := time.Now().Add(dscpCleanPortTimeout)

	var wg sync.WaitGroup
	for _, c := range cands {
		wg.Add(1)
		go func(conn *net.UDPConn) {
			defer wg.Done()
			_ = conn.SetReadDeadline(hardDeadline)

			var reqs [dscpCleanPortProbes][]byte
			for i := 0; i < dscpCleanPortProbes; i++ {
				req := make([]byte, 20)
				req[0], req[1] = 0x00, 0x01 // STUN Binding Request
				binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
				_, _ = rand.Read(req[8:20])
				reqs[i] = req
			}

			var sentNano [dscpCleanPortProbes]atomic.Int64
			t0 := time.Now()
			sentNano[0].Store(t0.UnixNano())
			if _, err := conn.WriteToUDP(reqs[0], remote); err != nil {
				resCh <- stunCandResult{conn: conn}
				return
			}

			probeDone := make(chan struct{})
			sendDone := make(chan struct{})
			go func() {
				defer close(sendDone)
				for s := 1; s < dscpCleanPortProbes; s++ {
					select {
					case <-stopCh:
						return
					case <-probeDone:
						return
					case <-time.After(dscpCleanPortSpacing):
					}
					sentNano[s].Store(time.Now().UnixNano())
					_, _ = conn.WriteToUDP(reqs[s], remote)
				}
			}()

			buf := make([]byte, 512)
			var got [dscpCleanPortProbes]bool
			var totalMs int64
			gotCnt := 0
			for gotCnt < dscpCleanPortProbes {
				n, fromAddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					if isUDPMsgSizeErr(err) {
						continue
					}
					break
				}
				if fromAddr == nil || !fromAddr.IP.Equal(remote.IP) {
					continue
				}
				now := time.Now()
				reply := buf[:n]
				for s := 0; s < dscpCleanPortProbes; s++ {
					if got[s] || !ValidateGameStatelessReply(ProtoSTUN, reqs[s], reply) {
						continue
					}
					got[s] = true
					gotCnt++
					baseNano := sentNano[s].Load()
					base := t0.Add(time.Duration(s) * dscpCleanPortSpacing)
					if baseNano > 0 {
						base = time.Unix(0, baseNano)
					}
					totalMs += max(int64(1), now.Sub(base).Milliseconds())
					break
				}
			}
			close(probeDone)
			<-sendDone

			out := stunCandResult{conn: conn, replies: gotCnt}
			if gotCnt > 0 {
				out.avgMs = totalMs / int64(gotCnt)
			}
			resCh <- out
		}(c)
	}

	var results []stunCandResult
	received := 0
	fullCount := 0
	fastFullCount := 0
	stopped := false
	var graceTimer <-chan time.Time
	deadlineTimer := time.NewTimer(dscpCleanPortTimeout)
	defer deadlineTimer.Stop()

collectLoop:
	for received < len(cands) {
		select {
		case <-stopCh:
			stopped = true
			break collectLoop
		case r := <-resCh:
			received++
			results = append(results, r)
			if r.replies >= dscpCleanPortProbes {
				fullCount++
				if r.avgMs <= dscpCleanPortFastThresholdMs {
					fastFullCount++
				}
				if graceTimer == nil && (fastFullCount >= 2 || fullCount >= 4) {
					graceTimer = time.After(25 * time.Millisecond)
				}
			}
		case <-graceTimer:
			break collectLoop
		case <-deadlineTimer.C:
			break collectLoop
		}
	}

	past := time.Now().Add(-time.Second)
	for _, c := range cands {
		_ = c.SetReadDeadline(past)
	}
	wg.Wait()

	for len(resCh) > 0 {
		results = append(results, <-resCh)
	}

	if stopped {
		for _, r := range results {
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}
		return nil, 0
	}

	good := make([]stunCandResult, 0, len(results))
	for _, r := range results {
		if r.replies > 0 {
			good = append(good, r)
		} else if r.conn != nil {
			_ = r.conn.Close()
		}
	}
	if len(good) == 0 {
		return nil, 0
	}

	sort.Slice(good, func(i, j int) bool {
		if good[i].replies != good[j].replies {
			return good[i].replies > good[j].replies
		}
		return good[i].avgMs < good[j].avgMs
	})
	winner := good[0]
	for _, r := range good[1:] {
		if r.conn != nil {
			_ = r.conn.Close()
		}
	}
	_ = winner.conn.SetReadDeadline(time.Time{})
	return winner.conn, winner.avgMs
}

func runDSCPProbeAgainstAddr(conn *net.UDPConn, remote *net.UDPAddr, stopCh <-chan struct{}, setDSCP func(uint8)) (base, cs4, ef dscpProbeStats) {
	if setDSCP != nil {
		defer setDSCP(DSCPDefault)
	}

	var totalMs [3]int64
	classes := [3]uint8{DSCPDefault, DSCPGameCS4, DSCPVoiceEF}
	stats := [3]*dscpProbeStats{&base, &cs4, &ef}
	buf := make([]byte, 512)

	for round := 0; round < dscpProbeRounds; round++ {
		for idx, dscp := range classes {
			select {
			case <-stopCh:
				return base, cs4, ef
			default:
			}
			if setDSCP != nil {
				setDSCP(dscp)
			}

			req := make([]byte, 20)
			req[0], req[1] = 0x00, 0x01 // STUN Binding Request
			binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
			_, _ = rand.Read(req[8:20])

			stats[idx].sent++
			t0 := time.Now()
			if _, err := conn.WriteToUDP(req, remote); err != nil {
				continue
			}

			deadline := t0.Add(dscpProbeReadTimeout)
			for {
				_ = conn.SetReadDeadline(deadline)
				n, fromAddr, err := conn.ReadFromUDP(buf)
				if err != nil {
					if isUDPMsgSizeErr(err) {
						continue
					}
					select {
					case <-stopCh:
						return base, cs4, ef
					default:
					}
					break
				}
				if fromAddr == nil || !fromAddr.IP.Equal(remote.IP) {
					continue
				}
				if !ValidateGameStatelessReply(ProtoSTUN, req, buf[:n]) {
					continue
				}
				stats[idx].ok++
				totalMs[idx] += max(int64(1), time.Since(t0).Milliseconds())
				break
			}
		}
	}

	for i := range stats {
		if stats[i].ok > 0 {
			stats[i].avgMs = totalMs[i] / int64(stats[i].ok)
		}
	}
	return base, cs4, ef
}

// startDSCPProbeAsync verifies on ONE single UDP socket (eliminating ECMP port noise) whether
// real wire-level IPv4 DSCP bits stamped via WinDivert (CS4=32, EF=46) pass cleanly through
// the user's router and ISP without packet loss or latency inflation.
func (e *Engine) startDSCPProbeAsync(sess *engineSession, opts Options) {
	if sess == nil {
		return
	}
	stopCh, gen := sess.resetDSCPProbe()
	if stopCh == nil {
		return
	}
	e.mu.Lock()
	if !e.running || e.session != sess || sess.stopping.Load() || !e.dscpWanted.Load() || !sess.isCurrentDSCPGen(gen) {
		e.mu.Unlock()
		return
	}
	e.dscpProbing = true
	e.dscpStatus = "probing"
	sess.dscpWG.Add(1)
	e.mu.Unlock()

	go func() {
		defer func() {
			e.mu.Lock()
			if e.session == sess && sess.isCurrentDSCPGen(gen) {
				e.dscpProbing = false
			}
			e.mu.Unlock()
			sess.dscpWG.Done()
		}()

		targets := []string{"stun.l.google.com:19302", "stun1.l.google.com:19302"}
		if opts.IncludeGames {
			targets = []string{"stun.cloudflare.com:3478", "stun.sipgate.net:3478", "stun.l.google.com:19302"}
		}

		var bestVerdict = dscpVerdict{status: "unverified"}
		var bestBase, bestCS4, bestEF dscpProbeStats
		var bestTarget string

		resolveUDPAddrCancellable := func(target string) *net.UDPAddr {
			host, portStr, err := net.SplitHostPort(target)
			if err != nil {
				return nil
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				return nil
			}
			if ip := net.ParseIP(host); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					return &net.UDPAddr{IP: v4, Port: port}
				}
				return nil
			}
			rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
			stopWait := make(chan struct{})
			defer close(stopWait)
			go func() {
				select {
				case <-stopCh:
					rCancel()
				case <-stopWait:
				}
			}()
			ips, err := net.DefaultResolver.LookupIPAddr(rCtx, host)
			rCancel()
			if err != nil {
				return nil
			}
			for _, ipa := range ips {
				if v4 := ipa.IP.To4(); v4 != nil {
					return &net.UDPAddr{IP: v4, Port: port}
				}
			}
			return nil
		}

		probeTarget := func(target string) (dscpVerdict, dscpProbeStats, dscpProbeStats, dscpProbeStats, bool) {
			remote := resolveUDPAddrCancellable(target)
			if remote == nil {
				return dscpVerdict{status: "unverified"}, dscpProbeStats{}, dscpProbeStats{}, dscpProbeStats{}, false
			}
			conn, _ := selectCleanSTUNSocket(remote, opts.BoundIfIndex, stopCh)
			if conn == nil {
				return dscpVerdict{status: "unverified"}, dscpProbeStats{}, dscpProbeStats{}, dscpProbeStats{}, false
			}
			doneCh := make(chan struct{})
			go func() {
				select {
				case <-stopCh:
					_ = conn.Close()
				case <-doneCh:
				}
			}()
			defer func() {
				// Clear probe port BEFORE closing conn so a recycled ephemeral port never gets DSCP-tagged.
				e.dscpProbePort.Store(0)
				e.dscpProbeVal.Store(0)
				close(doneCh)
				_ = conn.Close()
			}()

			srcPort := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
			e.dscpProbePort.Store(uint32(srcPort))

			base, cs4, ef := runDSCPProbeAgainstAddr(conn, remote, stopCh, func(val uint8) {
				e.dscpProbeVal.Store(uint32(val))
			})
			return evaluateDSCPProbe(base, cs4, ef), base, cs4, ef, true
		}

		for _, target := range targets {
			select {
			case <-stopCh:
				return
			default:
			}
			v, base, cs4, ef, ok := probeTarget(target)
			select {
			case <-stopCh:
				return
			default:
			}
			if !ok {
				continue
			}
			bestVerdict, bestBase, bestCS4, bestEF, bestTarget = v, base, cs4, ef, target
			if base.sent > 0 && base.ok == base.sent {
				break
			}
		}

		e.applyDSCPVerdict(sess, stopCh, gen, bestVerdict, bestBase, bestCS4, bestEF, bestTarget)
	}()
}

func (e *Engine) applyDSCPVerdict(sess *engineSession, stopCh <-chan struct{}, gen uint64, v dscpVerdict, base, cs4, ef dscpProbeStats, target string) {
	select {
	case <-stopCh:
		return
	default:
	}
	e.mu.Lock()
	if e.session != sess || (sess != nil && !sess.isCurrentDSCPGen(gen)) || !e.dscpWanted.Load() {
		e.mu.Unlock()
		return
	}
	e.dscpVoice.Store(uint32(v.voiceDSCP))
	e.dscpGame.Store(uint32(v.gameDSCP))
	e.dscpStatus = v.status
	e.dscpProbed = true
	e.mu.Unlock()

	switch v.status {
	case "ok":
		log.Printf("[gamefilter] DSCP QoS автопроверка (%s): OK (база=%dмс [%d/%d], CS4=%dмс [%d/%d], EF=%dмс [%d/%d]) — приоритет Discord=EF(46), Игры=CS4(32) активен",
			target, base.avgMs, base.ok, base.sent, cs4.avgMs, cs4.ok, cs4.sent, ef.avgMs, ef.ok, ef.sent)
	case "degraded_ef":
		log.Printf("[gamefilter] DSCP QoS автопроверка (%s): EF(46) нестабилен (база=%dмс [%d/%d], CS4=%dмс [%d/%d], EF=%dмс [%d/%d]) — DSCP-метки отключены для стабильности",
			target, base.avgMs, base.ok, base.sent, cs4.avgMs, cs4.ok, cs4.sent, ef.avgMs, ef.ok, ef.sent)
	case "degraded_cs4":
		log.Printf("[gamefilter] DSCP QoS автопроверка (%s): CS4(32) нестабилен (база=%dмс [%d/%d], CS4=%dмс [%d/%d], EF=%dмс [%d/%d]) — активен только Discord=EF(46)",
			target, base.avgMs, base.ok, base.sent, cs4.avgMs, cs4.ok, cs4.sent, ef.avgMs, ef.ok, ef.sent)
	case "blocked":
		log.Printf("[gamefilter] DSCP QoS автопроверка (%s): роутер/провайдер режет или тормозит DSCP (база=%dмс [%d/%d], CS4=%dмс [%d/%d], EF=%dмс [%d/%d]) — метки автоматически отключены",
			target, base.avgMs, base.ok, base.sent, cs4.avgMs, cs4.ok, cs4.sent, ef.avgMs, ef.ok, ef.sent)
	default:
		log.Printf("[gamefilter] DSCP QoS автопроверка: STUN-серверы не ответили — метки временно не ставятся")
	}
}
