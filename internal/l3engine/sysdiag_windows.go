//go:build windows

package l3engine

import (
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// SystemDiagSnapshot holds read-only Windows environment metadata for diagnostic reports.
type SystemDiagSnapshot struct {
	OSVersion           string
	WinDivertStartType  string
	WinINETProxyEnabled bool
	WinINETProxyServer  string
	AdapterDNSv4        string
}

// ReadSystemDiagSnapshot inspects OS version, WinDivert service start type, WinINET proxy settings,
// and active adapter IPv4 DNS servers strictly via read-only Windows registry calls (zero subprocesses).
func ReadSystemDiagSnapshot(localIPv4 string) SystemDiagSnapshot {
	var snap SystemDiagSnapshot

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		prod, _, _ := k.GetStringValue("ProductName")
		disp, _, _ := k.GetStringValue("DisplayVersion")
		build, _, _ := k.GetStringValue("CurrentBuildNumber")
		ubr, _, uerr := k.GetIntegerValue("UBR")
		k.Close()
		parts := make([]string, 0, 3)
		if p := strings.TrimSpace(prod); p != "" {
			if bn, berr := strconv.Atoi(strings.TrimSpace(build)); berr == nil && bn >= 22000 && strings.HasPrefix(p, "Windows 10") {
				p = strings.Replace(p, "Windows 10", "Windows 11", 1)
			}
			parts = append(parts, p)
		}
		if d := strings.TrimSpace(disp); d != "" {
			parts = append(parts, d)
		}
		if b := strings.TrimSpace(build); b != "" {
			if uerr == nil {
				parts = append(parts, fmt.Sprintf("(build %s.%d)", b, ubr))
			} else {
				parts = append(parts, fmt.Sprintf("(build %s)", b))
			}
		}
		snap.OSVersion = strings.Join(parts, " ")
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\WinDivert`, registry.QUERY_VALUE); err == nil {
		startVal, _, serr := k.GetIntegerValue("Start")
		delFlag, _, derr := k.GetIntegerValue("DeleteFlag")
		k.Close()
		if serr == nil {
			if startVal == 4 && derr == nil && delFlag == 1 {
				snap.WinDivertStartType = "delete-pending / delete-on-close"
			} else {
				switch startVal {
				case 0:
					snap.WinDivertStartType = "boot"
				case 1:
					snap.WinDivertStartType = "system"
				case 2:
					snap.WinDivertStartType = "auto"
				case 3:
					snap.WinDivertStartType = "demand"
				case 4:
					snap.WinDivertStartType = "disabled"
				default:
					snap.WinDivertStartType = fmt.Sprintf("unknown(%d)", startVal)
				}
			}
		}
	} else {
		snap.WinDivertStartType = "not_installed"
	}

	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE); err == nil {
		en, _, _ := k.GetIntegerValue("ProxyEnable")
		srv, _, _ := k.GetStringValue("ProxyServer")
		k.Close()
		snap.WinINETProxyEnabled = en != 0
		snap.WinINETProxyServer = strings.TrimSpace(srv)
	}

	if targetIP := strings.TrimSpace(localIPv4); targetIP != "" {
		const ifBase = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`
		if baseKey, err := registry.OpenKey(registry.LOCAL_MACHINE, ifBase, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS); err == nil {
			subNames, rerr := baseKey.ReadSubKeyNames(-1)
			baseKey.Close()
			if rerr == nil {
				for _, subName := range subNames {
					subKey, serr := registry.OpenKey(registry.LOCAL_MACHINE, ifBase+`\`+subName, registry.QUERY_VALUE)
					if serr != nil {
						continue
					}
					matched := false
					if ips, _, ierr := subKey.GetStringsValue("IPAddress"); ierr == nil {
						for _, ip := range ips {
							if strings.TrimSpace(ip) == targetIP {
								matched = true
								break
							}
						}
					}
					if !matched {
						if dhcpIP, _, derr := subKey.GetStringValue("DhcpIPAddress"); derr == nil && strings.TrimSpace(dhcpIP) == targetIP {
							matched = true
						}
					}
					if matched {
						ns, _, _ := subKey.GetStringValue("NameServer")
						if strings.TrimSpace(ns) == "" {
							ns, _, _ = subKey.GetStringValue("DhcpNameServer")
						}
						snap.AdapterDNSv4 = strings.TrimSpace(ns)
						subKey.Close()
						break
					}
					subKey.Close()
				}
			}
		}
	}

	return snap
}
