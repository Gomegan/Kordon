//go:build windows

package gamefilter

import (
	"crypto/rand"
	"encoding/binary"
	"log"
	"net"
	"time"

	"kordon/internal/netif"
)

const (
	dscpProbeRounds      = 3
	dscpProbeReadTimeout = 400 * time.Millisecond
)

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
				n, _, err := conn.ReadFromUDP(buf)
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
func (e *Engine) startDSCPProbeAsync(opts Options) {
	e.mu.Lock()
	if !e.running || e.stopping.Load() || !e.dscpWanted.Load() || e.dscpProbing {
		e.mu.Unlock()
		return
	}
	if e.dscpStopCh == nil {
		e.dscpStopCh = make(chan struct{})
	}
	stopCh := e.dscpStopCh
	e.dscpProbing = true
	e.dscpStatus = "probing"
	e.dscpWG.Add(1)
	e.mu.Unlock()

	go func() {
		defer func() {
			e.mu.Lock()
			e.dscpProbing = false
			e.mu.Unlock()
			e.dscpWG.Done()
		}()

		targets := []string{"stun.l.google.com:19302", "stun1.l.google.com:19302"}
		if opts.IncludeGames {
			targets = []string{"stun.cloudflare.com:3478", "stun.sipgate.net:3478", "stun.l.google.com:19302"}
		}

		conn, err := netif.ListenBoundUDP4(0, opts.BoundIfIndex)
		if err != nil {
			e.applyDSCPVerdict(stopCh, dscpVerdict{status: "unverified"}, dscpProbeStats{}, dscpProbeStats{}, dscpProbeStats{}, "")
			return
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
			close(doneCh)
			_ = conn.Close()
		}()

		srcPort := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
		e.dscpProbePort.Store(uint32(srcPort))
		defer func() {
			e.dscpProbePort.Store(0)
			e.dscpProbeVal.Store(0)
		}()

		var bestVerdict = dscpVerdict{status: "unverified"}
		var bestBase, bestCS4, bestEF dscpProbeStats
		var bestTarget string

		for _, target := range targets {
			select {
			case <-stopCh:
				return
			default:
			}
			remote, rerr := net.ResolveUDPAddr("udp4", target)
			if rerr != nil || remote == nil {
				continue
			}
			base, cs4, ef := runDSCPProbeAgainstAddr(conn, remote, stopCh, func(val uint8) {
				e.dscpProbeVal.Store(uint32(val))
			})
			select {
			case <-stopCh:
				return
			default:
			}
			v := evaluateDSCPProbe(base, cs4, ef)
			bestVerdict, bestBase, bestCS4, bestEF, bestTarget = v, base, cs4, ef, target
			if base.ok >= 2 {
				break
			}
		}

		e.applyDSCPVerdict(stopCh, bestVerdict, bestBase, bestCS4, bestEF, bestTarget)
	}()
}

func (e *Engine) applyDSCPVerdict(stopCh <-chan struct{}, v dscpVerdict, base, cs4, ef dscpProbeStats, target string) {
	select {
	case <-stopCh:
		return
	default:
	}
	e.mu.Lock()
	if e.stopping.Load() || !e.dscpWanted.Load() {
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
		log.Printf("[gamefilter] DSCP QoS автопроверка (%s): EF(46) нестабилен (база=%dмс [%d/%d], CS4=%dмс [%d/%d], EF=%dмс [%d/%d]) — Discord и игры переведены на безопасный CS4(32)",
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
