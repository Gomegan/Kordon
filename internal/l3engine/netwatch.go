package l3engine

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"kordon/internal/netif"
)

// NetworkSignature identifies the currently active Windows network/ISP connection using
// a zero-spawn kernel routing lookup (<0.1ms, no child processes!).
type NetworkSignature struct {
	InterfaceName string `json:"interface_name"`
	LocalIP       string `json:"local_ip"`
	Subnet        string `json:"subnet"`
	Key           string `json:"key"`
}

// DetectNetworkSignature performs a pure-Go kernel route lookup to identify the active primary
// network interface and IPv4 subnet without spawning PowerShell or sending any network packets.
func DetectNetworkSignature() NetworkSignature {
	// UDP Dial does NOT transmit packets; it asks the OS routing table which local IP reaches the internet.
	conn, err := net.DialTimeout("udp4", "8.8.8.8:53", 500*time.Millisecond)
	if err != nil {
		return NetworkSignature{}
	}
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	_ = conn.Close()
	if !ok || localAddr.IP == nil {
		return NetworkSignature{}
	}
	v4 := localAddr.IP.To4()
	if v4 == nil || v4.IsLinkLocalUnicast() || v4.IsLoopback() || v4.IsUnspecified() {
		return NetworkSignature{}
	}

	ifaceName := "default"
	subnet := fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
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
				if ip4 := ipNet.IP.To4(); ip4 != nil && ip4.Equal(v4) {
					ifaceName = iface.Name
					ones, _ := ipNet.Mask.Size()
					masked := ip4.Mask(ipNet.Mask)
					subnet = fmt.Sprintf("%s/%d", masked.String(), ones)
					break
				}
			}
		}
	}

	// Ignore VPN virtual TUN interfaces so turning on a VPN temporarily isn't cached as an ISP profile
	if netif.IsVirtualOrVPNInterface(ifaceName) {
		if ifIdx, _ := netif.DetectPhysicalInterface(); ifIdx != 0 {
			if iface, err := net.InterfaceByIndex(int(ifIdx)); err == nil {
				if addrs, err := iface.Addrs(); err == nil {
					for _, a := range addrs {
						ipNet, ok := a.(*net.IPNet)
						if !ok || ipNet.IP == nil {
							continue
						}
						ip4 := ipNet.IP.To4()
						if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
							continue
						}
						ones, _ := ipNet.Mask.Size()
						masked := ip4.Mask(ipNet.Mask)
						pSubnet := fmt.Sprintf("%s/%d", masked.String(), ones)
						return NetworkSignature{
							InterfaceName: iface.Name,
							LocalIP:       ip4.String(),
							Subnet:        pSubnet,
							Key:           fmt.Sprintf("%s|%s", iface.Name, pSubnet),
						}
					}
				}
			}
		}
		return NetworkSignature{
			InterfaceName: ifaceName,
			LocalIP:       v4.String(),
			Subnet:        subnet,
			Key:           "",
		}
	}

	return NetworkSignature{
		InterfaceName: ifaceName,
		LocalIP:       v4.String(),
		Subnet:        subnet,
		Key:           fmt.Sprintf("%s|%s", ifaceName, subnet),
	}
}

// WatchNetworkChanges monitors for Ethernet <-> Wi-Fi <-> Mobile Hotspot switches every 15 seconds
// (zero process spawns, paused while any game is running, 2-tick debounce ignoring transient flaps)
// and dispatches onChanged asynchronously so ctx.Done() is never blocked.
func WatchNetworkChanges(ctx context.Context, isGameRunning func() string, onChanged func(prev, cur NetworkSignature)) {
	last := DetectNetworkSignature()
	var pendingKey string
	var pendingSig NetworkSignature
	var pendingTicks int
	var notifyBusy = make(chan struct{}, 1)
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	dispatch := func(prev, cur NetworkSignature) {
		if onChanged == nil {
			return
		}
		select {
		case notifyBusy <- struct{}{}:
			go func() {
				defer func() { <-notifyBusy }()
				onChanged(prev, cur)
			}()
		default:
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if isGameRunning != nil && isGameRunning() != "" {
				continue
			}
			cur := DetectNetworkSignature()
			if cur.Key == "" {
				pendingKey = ""
				pendingTicks = 0
				continue
			}
			if cur.Key == last.Key {
				pendingKey = ""
				pendingTicks = 0
				continue
			}
			if cur.Key != pendingKey {
				pendingKey = cur.Key
				pendingSig = cur
				pendingTicks = 1
				continue
			}
			pendingTicks++
			if pendingTicks < 2 {
				continue
			}
			prev := last
			last = pendingSig
			pendingKey = ""
			pendingTicks = 0
			if prev.Key == "" {
				log.Printf("[netwatch] сеть поднялась после офлайн-старта: %s", last.Key)
			} else {
				log.Printf("[netwatch] обнаружена смена сети/провайдера: %s -> %s", prev.Key, last.Key)
			}
			dispatch(prev, last)
		}
	}
}
