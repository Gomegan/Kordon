//go:build windows

package gamefilter

import (
	"encoding/binary"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	afInet           = 2
	udpTableOwnerPID = 1
)

var (
	iphlpapiDLL             = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedUdpTable = iphlpapiDLL.NewProc("GetExtendedUdpTable")
)

type portOwnerResolver struct {
	mu          sync.Mutex
	portToExe   map[uint16]string
	lastRefresh time.Time
}

func newPortOwnerResolver() *portOwnerResolver {
	return &portOwnerResolver{
		portToExe: make(map[uint16]string, 128),
	}
}

// OwnerExe returns the lowercase executable name owning the given local IPv4 UDP port
// (or empty string if unknown / ephemeral socket already closed). Refreshes via zero-spawn
// Win32 GetExtendedUdpTable + CreateToolhelp32Snapshot (<0.3ms).
func (r *portOwnerResolver) OwnerExe(srcPort uint16) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()
	if exe, ok := r.portToExe[srcPort]; ok && now.Sub(r.lastRefresh) < 2*time.Second {
		return exe
	}
	if now.Sub(r.lastRefresh) >= 250*time.Millisecond {
		r.refreshLocked()
		r.lastRefresh = now
	}
	return r.portToExe[srcPort]
}

func (r *portOwnerResolver) refreshLocked() {
	pidToExe := snapshotPIDToExe()
	portToPID := queryUDPv4PortOwners()
	if len(portToPID) == 0 {
		return
	}
	next := make(map[uint16]string, len(portToPID))
	for port, pid := range portToPID {
		if exe, ok := pidToExe[pid]; ok {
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
	var size uint32 = 16384
	for attempt := 0; attempt < 3; attempt++ {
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
			count := int(binary.LittleEndian.Uint32(buf[0:4]))
			out := make(map[uint16]uint32, count)
			offset := 4
			for i := 0; i < count && offset+12 <= len(buf); i++ {
				// MIB_UDPROW_OWNER_PID: dwLocalAddr(4) + dwLocalPort(4, network byte order in low 16 bits) + dwOwningPid(4)
				rawPort := binary.LittleEndian.Uint32(buf[offset+4 : offset+8])
				port := uint16(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF))
				pid := binary.LittleEndian.Uint32(buf[offset+8 : offset+12])
				if port != 0 && pid != 0 {
					out[port] = pid
				}
				offset += 12
			}
			return out
		}
		// ERROR_INSUFFICIENT_BUFFER (122) updates size; retry with larger buffer
		if ret != 122 {
			return nil
		}
		size += 4096
	}
	return nil
}
