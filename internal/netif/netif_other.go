//go:build !windows

package netif

import (
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

var virtualIfaceKeywords = []string{
	"tun",
	"wintun",
	"wireguard",
	"warp",
	"vpn",
	"rfvpn",
	"sing",
	"tailscale",
	"zerotier",
	"radmin",
	"tap",
	"vethernet",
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
}

// IsVirtualOrVPNInterface reports whether an adapter name matches common virtual, VPN, TUN/TAP, or container interfaces.
func IsVirtualOrVPNInterface(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	for _, kw := range virtualIfaceKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// DetectPhysicalInterface returns (0, "") on non-Windows platforms.
func DetectPhysicalInterface() (ifIdx uint32, alias string) { return 0, "" }

// SetIPv4UnicastIf is a no-op on non-Windows platforms.
func SetIPv4UnicastIf(fd uintptr, ifIdx uint32) error { return nil }

// ControlBindOutboundUDP returns nil on non-Windows platforms.
func ControlBindOutboundUDP(ifIdx uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}

// ControlBindPublicDial returns nil on non-Windows platforms.
func ControlBindPublicDial(ifIdx uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}

// ListenBoundUDP4 opens an unbound IPv4 UDP socket on non-Windows platforms.
func ListenBoundUDP4(port int, ifIdx uint32) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
}

// DialBoundUDP4 dials an IPv4 UDP upstream on non-Windows platforms.
func DialBoundUDP4(upstream string, timeout time.Duration, ifIdx uint32) (net.Conn, error) {
	return net.DialTimeout("udp4", upstream, timeout)
}

var _ = fmt.Sprintf
