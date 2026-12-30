//go:build windows

package gamefilter

import (
	"encoding/binary"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet           = 2
	udpTableOwnerPID = 1
)

var (
	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedUdpTable = iphlpapiDLL.NewProc("GetExtendedUdpTable")
)

type portOwnerResolver struct {
	mu              sync.Mutex
	portToExe       map[uint16]string
	pidToExe        map[uint32]string
	lastRefresh     time.Time
	lastMissRefresh time.Time
	lastFreshPort   uint16
	lastFreshAt     time.Time
	pidRefreshAt    time.Time
}

func newPortOwnerResolver() *portOwnerResolver {
	return &portOwnerResolver{
		portToExe: make(map[uint16]string, 128),
		pidToExe:  make(map[uint32]string, 128),
	}
}

// HasData reports whether at least one successful GetExtendedUdpTable snapshot populated port ownership data.
func (r *portOwnerResolver) HasData() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.portToExe) > 0
}

// OwnerExe returns the lowercase executable name owning the given local IPv4 UDP port
// (or empty string if unknown / ephemeral socket already closed). Refreshes via zero-spawn
// Win32 GetExtendedUdpTable + cached CreateToolhelp32Snapshot (<0.1ms on cache hit, 2ms miss cooldown).
func (r *portOwnerResolver) OwnerExe(srcPort uint16) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	exe, ok := r.portToExe[srcPort]
	if ok && now.Sub(r.lastRefresh) < 2*time.Second {
		return exe
	}
	if !ok {
		// On cache miss (brand-new socket), refresh immediately with a tight 2ms burst guard.
		if now.Sub(r.lastMissRefresh) >= 2*time.Millisecond {
			r.refreshLocked(now)
			r.lastRefresh = now
			r.lastMissRefresh = now
		}
		return r.portToExe[srcPort]
	}
	r.refreshLocked(now)
	r.lastRefresh = now
	return r.portToExe[srcPort]
}

// OwnerExeFresh bypasses the 2ms miss-refresh cooldown when a brand-new Discord IP Discovery socket
// appears immediately after a sibling socket miss, ensuring the 2nd socket is never misclassified.
// Repeated misses for the exact same unknown port are rate-limited to 50ms to prevent UDP table thrashing.
func (r *portOwnerResolver) OwnerExeFresh(srcPort uint16) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if exe, ok := r.portToExe[srcPort]; ok && now.Sub(r.lastRefresh) < 2*time.Second {
		return exe
	}
	if r.lastFreshPort != srcPort || now.Sub(r.lastFreshAt) >= 50*time.Millisecond {
		r.refreshLocked(now)
		r.lastRefresh = now
		r.lastMissRefresh = now
		r.lastFreshPort = srcPort
		r.lastFreshAt = now
	}
	return r.portToExe[srcPort]
}

func (r *portOwnerResolver) refreshLocked(now time.Time) {
	portToPID := queryUDPv4PortOwners()
	if len(portToPID) == 0 {
		return
	}
	needPIDSnapshot := len(r.pidToExe) == 0 || now.Sub(r.pidRefreshAt) >= time.Second
	if !needPIDSnapshot {
		for _, pid := range portToPID {
			if _, ok := r.pidToExe[pid]; !ok {
				needPIDSnapshot = true
				break
			}
		}
	}
	if needPIDSnapshot {
		r.pidToExe = snapshotPIDToExe()
		r.pidRefreshAt = now
	}
	next := make(map[uint16]string, len(portToPID))
	for port, pid := range portToPID {
		if exe, ok := r.pidToExe[pid]; ok {
			next[port] = exe
		}
	}
	r.portToExe = next
}

func snapshotPIDToExe() map[uint32]string {
	res := make(map[uint32]string, 128)
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return res
	}
	defer syscall.CloseHandle(snap)

	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syscall.Process32First(snap, &entry); err != nil {
		return res
	}
	for {
		name := strings.ToLower(syscall.UTF16ToString(entry.ExeFile[:]))
		if name != "" {
			res[entry.ProcessID] = name
		}
		if err := syscall.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return res
}

// queryUDPv4PortOwners queries Win32 GetExtendedUdpTable(AF_INET, UDP_TABLE_OWNER_PID)
// and returns local UDP port -> owning PID.
func queryUDPv4PortOwners() map[uint16]uint32 {
	const (
		maxUDPTableBytes = 16 << 20 // 16 MiB safety cap
		rowSize          = 12
	)
	var size uint32 = 16384
	for attempt := 0; attempt < 3; attempt++ {
		if size < 4 || uint64(size) > maxUDPTableBytes {
			return nil
		}
		buf := make([]byte, size)
		ret, _, _ := procGetExtendedUdpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE (faster)
			afInet,
			udpTableOwnerPID,
			0,
		)
		if ret == 0 { // NO_ERROR
			if len(buf) < 4 {
				return nil
			}
			rawCount := uint64(binary.LittleEndian.Uint32(buf[0:4]))
			maxRows := uint64(len(buf)-4) / rowSize
			if rawCount > maxRows {
				rawCount = maxRows
			}
			count := int(rawCount)
			out := make(map[uint16]uint32, count)
			offset := 4
			for i := 0; i < count; i++ {
				// MIB_UDPROW_OWNER_PID: dwLocalAddr(4) + dwLocalPort(4, network byte order in low 16 bits) + dwOwningPid(4)
				rawPort := binary.LittleEndian.Uint32(buf[offset+4 : offset+8])
				port := uint16(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF))
				pid := binary.LittleEndian.Uint32(buf[offset+8 : offset+12])
				if port != 0 && pid != 0 {
					out[port] = pid
				}
				offset += rowSize
			}
			return out
		}
		// ERROR_INSUFFICIENT_BUFFER (122) updates size; retry with larger buffer
		if ret != 122 {
			return nil
		}
		nextSize := uint64(size) + 4096
		if nextSize > maxUDPTableBytes {
			return nil
		}
		size = uint32(nextSize)
	}
	return nil
}
