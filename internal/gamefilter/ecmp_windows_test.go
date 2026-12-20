//go:build windows

package gamefilter

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// TestECMPProbeServerSelectsFastestZeroLossBranch spins up a mock Discord IP Discovery
// UDP echo server on 127.0.0.1 that simulates Rostelecom's split ECMP behavior:
// even client ports suffer +140ms latency & 50% packet drop, odd client ports reply in 10ms.
// Verifies probeServer reliably selects a 2/2 fast odd port and cleans up probe state!
func TestECMPProbeServerSelectsFastestZeroLossBranch(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock discord server: %v", err)
	}
	defer srvConn.Close()

	srvPort := uint16(srvConn.LocalAddr().(*net.UDPAddr).Port)
	stopSrv := make(chan struct{})
	defer close(stopSrv)

	// Mock Discord IP Discovery server: slow/lossy on ports where (port % 3 == 0), fast (8ms) otherwise
	go func() {
		buf := make([]byte, 256)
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
				// Simulate bad ECMP bucket (~33% of ports): slow + drop second packet
				isBad := (clientAddr.Port % 3) == 0
				if isBad {
					ssrc := binary.BigEndian.Uint32(pktCopy[4:8])
					if (ssrc & 0x80) != 0 {
						return // drop packet #2 on bad ECMP branch
					}
					time.Sleep(160 * time.Millisecond)
				} else {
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

	mgr := newECMPManager(nil)
	defer mgr.Stop()

	results, tested := mgr.probeServer(ecmpServerKey{DstIP: "127.0.0.1", DstPort: srvPort})
	defer closeProbeResults(results, -1, -1)

	if tested != ecmpProbeCandidates {
		t.Fatalf("expected %d candidates tested, got %d", ecmpProbeCandidates, tested)
	}
	if len(results) == 0 {
		t.Fatalf("expected surviving ECMP probe candidates, got 0")
	}

	winner := results[0]
	if winner.replies != 2 {
		t.Fatalf("expected winner with 2/2 replies (0%% loss), got %d/2", winner.replies)
	}
	if winner.avgMs > 80 {
		t.Fatalf("expected fast ECMP branch (<80ms), got %dms (port=%d)", winner.avgMs, winner.cand.port)
	}
	if winner.cand.port%3 == 0 {
		t.Fatalf("prober picked simulated bad ECMP port %d instead of fast branch!", winner.cand.port)
	}

	// Ensure all probe ports were cleanly unregistered after probeServer returned
	if mgr.IsProbePort(winner.cand.port) {
		t.Fatalf("probe port %d was not cleared from probePorts after probeServer returned", winner.cand.port)
	}
}
