//go:build windows

package netif

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipProtoIP              = 0
	ipUnicastIf            = 31
	errorInsufficientBuf   = 122
	mibIPForwardRowSize    = 56
	socketError            = ^uintptr(0)
	maxForwardTableEntries = 8192
)

var (
	modIphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIphlpapi.NewProc("GetIpForwardTable")
	modWs2_32             = windows.NewLazySystemDLL("ws2_32.dll")
	procSetsockopt        = modWs2_32.NewProc("setsockopt")
)

var virtualIfaceKeywords = []string{
	"tun",
	"wintun",
	"wireguard",
	"warp",
	"vpn",
	"rfvpn",
	"sing-box",
	"singbox",
	"clash",
	"mihomo",
	"mullvad",
	"proton",
	"outline",
	"tailscale",
	"zerotier",
	"radmin",
	"tap",
	"wsl",
	"hyper-v",
	"docker",
	"loopback",
	"vmware",
	"vmnet",
	"virtualbox",
	"vbox",
	"bluetooth",
	"npcap",
	"teredo",
	"6to4",
	"isatap",
	"ndiswan",
}

// IsVirtualOrVPNInterface reports whether an adapter name matches common virtual, VPN, TUN/TAP, or container interfaces.
// Preserves Hyper-V External Virtual Switches (physical host uplinks) while excluding internal/default switches.
func IsVirtualOrVPNInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	if low == "meta" {
		return true
	}
	if strings.Contains(low, "vethernet") {
		// Hyper-V External Switch carries the host's physical uplink; keep it eligible.
		if strings.Contains(low, "external") {
			return false
		}
		return true
	}
	for _, kw := range virtualIfaceKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// DetectPhysicalInterface finds the active primary physical IPv4 network interface (zero process spawns).
// Returns (0, "") if no suitable physical interface is detected.
func DetectPhysicalInterface() (ifIdx uint32, alias string) {
	if idx, name := detectViaForwardTable(); idx > 0 {
		return idx, name
	}
	return detectViaInterfaceScan()
}

func detectViaForwardTable() (uint32, string) {
	size := uint32(4096)
	var buf []byte
	ok := false
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		r1, _, _ := procGetIpForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, // bOrder = FALSE
		)
		if r1 == 0 {
			ok = true
			break
		}
		if r1 == errorInsufficientBuf && size > 0 && size <= 4*1024*1024 {
			continue
		}
		return 0, ""
	}
	if !ok || len(buf) < 4 {
		return 0, ""
	}
	numEntries := int(binary.LittleEndian.Uint32(buf[0:4]))
	if numEntries < 0 || numEntries > maxForwardTableEntries {
		return 0, ""
	}
	if 4+numEntries*mibIPForwardRowSize > len(buf) {
		numEntries = (len(buf) - 4) / mibIPForwardRowSize
	}

	var bestIdx uint32
	var bestName string
	var bestMetric uint32
	found := false

	for i := 0; i < numEntries; i++ {
		off := 4 + i*mibIPForwardRowSize
		dest := binary.LittleEndian.Uint32(buf[off : off+4])
		mask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		if dest != 0 || mask != 0 {
			continue
		}
		rowIdx := binary.LittleEndian.Uint32(buf[off+16 : off+20])
		metric1 := binary.LittleEndian.Uint32(buf[off+36 : off+40])
		if rowIdx == 0 {
			continue
		}
		iface, err := net.InterfaceByIndex(int(rowIdx))
		if err != nil || iface == nil {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if IsVirtualOrVPNInterface(iface.Name) {
			continue
		}
		if !found || metric1 < bestMetric {
			found = true
			bestIdx = rowIdx
			bestName = iface.Name
			bestMetric = metric1
		}
	}
	if !found {
		return 0, ""
	}
	return bestIdx, bestName
}

func detectViaInterfaceScan() (uint32, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if IsVirtualOrVPNInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsUnspecified() {
				continue
			}
			if iface.Index > 0 {
				return uint32(iface.Index), iface.Name
			}
		}
	}
	return 0, ""
}

// SetIPv4UnicastIf pins an IPv4 socket's outbound egress strictly to ifIdx via IP_UNICAST_IF.
// Per Windows Winsock specification, IP_UNICAST_IF takes the interface index in network byte order (big-endian).
func SetIPv4UnicastIf(fd uintptr, ifIdx uint32) error {
	if ifIdx == 0 {
		return nil
	}
	var beVal [4]byte
	binary.BigEndian.PutUint32(beVal[:], ifIdx)
	r1, _, lastErr := procSetsockopt.Call(
		fd,
		uintptr(ipProtoIP),
		uintptr(ipUnicastIf),
		uintptr(unsafe.Pointer(&beVal[0])),
		uintptr(len(beVal)),
	)
	if r1 == socketError {
		if lastErr != nil && !errors.Is(lastErr, syscall.Errno(0)) {
			return fmt.Errorf("setsockopt IP_UNICAST_IF(%d): %w", ifIdx, lastErr)
		}
		return fmt.Errorf("setsockopt IP_UNICAST_IF(%d) failed", ifIdx)
	}
	return nil
}

// ControlBindOutboundUDP returns a net.ListenConfig Control hook pinning udp4 sockets to ifIdx.
// Dual-stack "udp" and "udp6" sockets are skipped so IP_UNICAST_IF never triggers WSAEINVAL.
func ControlBindOutboundUDP(ifIdx uint32) func(network, address string, c syscall.RawConn) error {
	if ifIdx == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		if network != "udp4" {
			return nil
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = SetIPv4UnicastIf(fd, ifIdx)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

// ControlBindPublicDial returns a net.Dialer Control hook pinning outbound IPv4 dials to ifIdx,
// skipping IPv6, loopback, and unspecified targets.
func ControlBindPublicDial(ifIdx uint32) func(network, address string, c syscall.RawConn) error {
	if ifIdx == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		if network == "tcp6" || network == "udp6" {
			return nil
		}
		if host, _, err := net.SplitHostPort(address); err == nil {
			if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.To4() == nil) {
				return nil
			}
		}
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = SetIPv4UnicastIf(fd, ifIdx)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

// ListenBoundUDP4 opens an IPv4 UDP socket bound to 0.0.0.0:<port> whose outbound traffic is pinned to ifIdx.
func ListenBoundUDP4(port int, ifIdx uint32) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: ControlBindOutboundUDP(ifIdx)}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type %T", pc)
	}
	return conn, nil
}

// DialBoundUDP4 dials an IPv4 UDP upstream with outbound traffic pinned to ifIdx (except loopback/unspecified).
func DialBoundUDP4(upstream string, timeout time.Duration, ifIdx uint32) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
		Control: ControlBindPublicDial(ifIdx),
	}
	return d.Dial("udp4", upstream)
}
