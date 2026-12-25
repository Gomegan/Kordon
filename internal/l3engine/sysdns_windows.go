//go:build windows

package l3engine

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"kordon/internal/netif"
)

const (
	dnsMoveFileReplaceExisting = 0x1
	dnsMoveFileWriteThrough    = 0x8
)

var (
	modDnsapi                 = syscall.NewLazyDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")
	procMoveFileExWDNS        = kernel32DLL.NewProc("MoveFileExW")
)

// DNSBackup tracks the Windows interface whose IPv4/IPv6 DNS was temporarily pointed to Kordon's local DoH proxy.
// Persisted on disk so even after a BSOD, power loss, or Task Manager kill, original DNS can be cleanly restored.
type DNSBackup struct {
	InterfaceIndex  int      `json:"interface_index,omitempty"`
	InterfaceAlias  string   `json:"interface_alias"`
	PrevIPv4Servers []string `json:"prev_ipv4_servers"`
	PrevIPv6Servers []string `json:"prev_ipv6_servers"`
	IPv6Modified    bool     `json:"ipv6_modified"`
	backupPath      string
}

func (b *DNSBackup) netshTarget() string {
	if b != nil && b.InterfaceIndex > 0 {
		return strconv.Itoa(b.InterfaceIndex)
	}
	if b != nil {
		return b.InterfaceAlias
	}
	return ""
}

type primaryAdapterInfo struct {
	Index   int    `json:"index"`
	Alias   string `json:"alias"`
	V4      string `json:"v4"`
	V6      string `json:"v6"`
	V6Bound bool   `json:"v6_bound"`
}

// EnableLocalDNS points the active primary Windows network adapter's IPv4 DNS to 127.0.0.1
// (and IPv6 DNS to ::1 when IPv6 is bound on the adapter to prevent ISP IPv6 DNS leaks),
// persisting the pre-change configuration to backupPath before modifying Windows settings.
func EnableLocalDNS(backupPath string) (*DNSBackup, error) {
	return EnableLocalDNSWithOptions(backupPath, true)
}

// EnableLocalDNSWithOptions points the primary adapter's IPv4 DNS to 127.0.0.1,
// and points IPv6 DNS to ::1 only when allowIPv6 is true (i.e. [::1]:53 bound successfully)
// AND ms_tcpip6 is actually bound on the adapter.
func EnableLocalDNSWithOptions(backupPath string, allowIPv6 bool) (*DNSBackup, error) {
	prefIdx, _ := netif.DetectPhysicalInterface()
	ps := fmt.Sprintf(`
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$prefIdx = %d
$idx = 0
$alias = ''
$guid = $null
if ($prefIdx -gt 0) {
    $ad = Get-NetAdapter -InterfaceIndex $prefIdx -ErrorAction SilentlyContinue
    if ($ad -and $ad.Status -eq 'Up') {
        $idx = [int]$ad.ifIndex
        $alias = [string]$ad.Name
        $guid = $ad.InterfaceGuid
    }
}
if ($idx -le 0) {
    $rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'tun|wintun|wireguard|warp|vpn|rfvpn|sing|tailscale|zerotier|radmin|tap|vethernet|wsl|hyper-v|docker' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    if (-not $rt) { exit 1 }
    $idx = [int]$rt.InterfaceIndex
    $alias = [string]$rt.InterfaceAlias
    $guid = (Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue).InterfaceGuid
}
$v4 = ''
$v6 = ''
$v6Bound = $false
if ($guid) {
    $v4 = [string](Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name 'NameServer' -ErrorAction SilentlyContinue).NameServer
    $v6 = [string](Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name 'NameServer' -ErrorAction SilentlyContinue).NameServer
}
try {
    $b6 = Get-NetAdapterBinding -Name $alias -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
    if ($b6 -and $b6.Enabled) { $v6Bound = $true }
} catch {}
[PSCustomObject]@{index=$idx; alias=$alias; v4=$v4; v6=$v6; v6_bound=$v6Bound} | ConvertTo-Json -Compress
`, prefIdx)
	cmd := exec.Command("powershell", "-NoProfile", "-Command", ps)
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("detect primary adapter for DoH DNS: %w", err)
	}
	cleanOut := strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff"))
	var info primaryAdapterInfo
	if err := json.Unmarshal([]byte(cleanOut), &info); err != nil {
		return nil, fmt.Errorf("parse primary adapter json (%q): %w", cleanOut, err)
	}
	info.Alias = strings.TrimSpace(info.Alias)
	if info.Index <= 0 && info.Alias == "" {
		return nil, fmt.Errorf("empty primary adapter info")
	}
	alias := info.Alias
	if alias == "" {
		alias = fmt.Sprintf("ifIndex:%d", info.Index)
	}

	sameAdapter := func(b *DNSBackup, cur primaryAdapterInfo) bool {
		if b == nil {
			return false
		}
		if b.InterfaceIndex > 0 && cur.Index > 0 && b.InterfaceIndex == cur.Index {
			return true
		}
		return b.InterfaceAlias != "" && strings.EqualFold(b.InterfaceAlias, cur.Alias)
	}

	// If a crash-recovery backup already exists: preserve it for the same adapter, or restore the old adapter FIRST
	// if the user switched NICs after a crash (e.g. Ethernet -> Wi-Fi) so the old adapter never stays bricked on 127.0.0.1!
	var backup *DNSBackup
	if backupPath != "" {
		if existing, loadErr := loadDNSBackup(backupPath); loadErr == nil {
			if sameAdapter(existing, info) {
				backup = existing
				backup.InterfaceIndex = info.Index
				backup.InterfaceAlias = alias
				log.Printf("[dns] найден сохранённый бэкап DNS после предыдущего аварийного завершения (интерфейс %q, idx=%d)", alias, info.Index)
			} else {
				log.Printf("[dns] обнаружен аварийный бэкап другого адаптера %q (idx=%d) — восстанавливаем его перед переключением %q",
					existing.InterfaceAlias, existing.InterfaceIndex, alias)
				existing.Restore()
			}
		}
	}

	if backup == nil {
		splitServers := func(raw string) []string {
			return strings.FieldsFunc(raw, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t' || r == ';'
			})
		}
		var prevV4, prevV6 []string
		for _, ip := range splitServers(info.V4) {
			if ip = strings.TrimSpace(ip); ip != "" && ip != "127.0.0.1" && net.ParseIP(ip) != nil {
				prevV4 = append(prevV4, ip)
			}
		}
		for _, ip := range splitServers(info.V6) {
			if ip = strings.TrimSpace(ip); ip != "" && ip != "::1" && !strings.HasPrefix(strings.ToLower(ip), "fec0:") && net.ParseIP(ip) != nil {
				prevV6 = append(prevV6, ip)
			}
		}
		backup = &DNSBackup{
			InterfaceIndex:  info.Index,
			InterfaceAlias:  alias,
			PrevIPv4Servers: prevV4,
			PrevIPv6Servers: prevV6,
			backupPath:      backupPath,
		}
	}

	// Persist backup to disk BEFORE changing adapter DNS so even instant power loss can never lose it.
	if backupPath != "" {
		_ = saveDNSBackup(backupPath, backup)
	}

	target := backup.netshTarget()
	setV4 := exec.Command("netsh", "interface", "ipv4", "set", "dns", "name="+target, "source=static", "addr=127.0.0.1", "validate=no")
	hideWindow(setV4)
	if outSet, err := setV4.CombinedOutput(); err != nil {
		if backup.InterfaceIndex > 0 {
			fb := exec.Command("powershell", "-NoProfile", "-Command",
				fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses ('127.0.0.1')", backup.InterfaceIndex))
			hideWindow(fb)
			if fbOut, fbErr := fb.CombinedOutput(); fbErr != nil {
				return nil, fmt.Errorf("set local IPv4 DNS on %q (idx=%d): %v (%s) | fallback: %v (%s)",
					alias, backup.InterfaceIndex, err, strings.TrimSpace(string(outSet)), fbErr, strings.TrimSpace(string(fbOut)))
			}
		} else {
			return nil, fmt.Errorf("set local IPv4 DNS on %q: %v (%s)", alias, err, strings.TrimSpace(string(outSet)))
		}
	}

	// Also point IPv6 DNS on this adapter to ::1 ONLY when Kordon bound [::1]:53 AND ms_tcpip6 is enabled.
	if allowIPv6 && info.V6Bound {
		setV6 := exec.Command("netsh", "interface", "ipv6", "set", "dns", "name="+target, "source=static", "addr=::1", "validate=no")
		hideWindow(setV6)
		if err := setV6.Run(); err == nil {
			backup.IPv6Modified = true
			if backupPath != "" {
				_ = saveDNSBackup(backupPath, backup)
			}
		}
	}

	flushWindowsDNS()

	if backup.IPv6Modified {
		log.Printf("[dns] системный DNS интерфейса %q переключён на 127.0.0.1 + ::1 (защита IPv4+IPv6 DoH; бэкап сохранён на диск)", alias)
	} else {
		log.Printf("[dns] системный DNS интерфейса %q переключён на 127.0.0.1 (защита DoH; бэкап сохранён на диск)", alias)
	}
	return backup, nil
}

// Restore reverts the adapter's IPv4 and IPv6 DNS settings back to DHCP or previously configured static servers,
// and removes the crash-recovery backup file.
func (b *DNSBackup) Restore() {
	if b == nil || (b.InterfaceAlias == "" && b.InterfaceIndex <= 0) {
		return
	}
	formatPSServers := func(servers []string) string {
		var quoted []string
		for _, s := range servers {
			if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
				quoted = append(quoted, "'"+ip.String()+"'")
			}
		}
		return strings.Join(quoted, ",")
	}
	target := b.netshTarget()
	if len(b.PrevIPv4Servers) == 0 {
		cmd := exec.Command("netsh", "interface", "ipv4", "set", "dns", "name="+target, "source=dhcp")
		hideWindow(cmd)
		if err := cmd.Run(); err != nil && b.InterfaceIndex > 0 {
			fb := exec.Command("powershell", "-NoProfile", "-Command",
				fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", b.InterfaceIndex))
			hideWindow(fb)
			_ = fb.Run()
		}
	} else {
		cmd := exec.Command("netsh", "interface", "ipv4", "set", "dns", "name="+target, "source=static", "addr="+b.PrevIPv4Servers[0], "validate=no")
		hideWindow(cmd)
		v4Err := cmd.Run()
		for i := 1; i < len(b.PrevIPv4Servers); i++ {
			add := exec.Command("netsh", "interface", "ipv4", "add", "dns", "name="+target, "addr="+b.PrevIPv4Servers[i], fmt.Sprintf("index=%d", i+1), "validate=no")
			hideWindow(add)
			if err := add.Run(); err != nil && v4Err == nil {
				v4Err = err
			}
		}
		if v4Err != nil && b.InterfaceIndex > 0 {
			if list := formatPSServers(b.PrevIPv4Servers); list != "" {
				fb := exec.Command("powershell", "-NoProfile", "-Command",
					fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list))
				hideWindow(fb)
				_ = fb.Run()
			}
		}
	}

	if b.IPv6Modified {
		if len(b.PrevIPv6Servers) == 0 {
			cmd := exec.Command("netsh", "interface", "ipv6", "set", "dns", "name="+target, "source=dhcp")
			hideWindow(cmd)
			if err := cmd.Run(); err != nil {
				delCmd := exec.Command("netsh", "interface", "ipv6", "delete", "dnsservers", "name="+target, "address=all", "validate=no")
				hideWindow(delCmd)
				if derr := delCmd.Run(); derr != nil && b.InterfaceIndex > 0 {
					// ResetServerAddresses resets BOTH IPv4 and IPv6; re-apply static IPv4 right after if present.
					fb := exec.Command("powershell", "-NoProfile", "-Command",
						fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", b.InterfaceIndex))
					hideWindow(fb)
					_ = fb.Run()
					if list := formatPSServers(b.PrevIPv4Servers); list != "" {
						reV4 := exec.Command("powershell", "-NoProfile", "-Command",
							fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list))
						hideWindow(reV4)
						_ = reV4.Run()
					}
				}
			}
		} else {
			cmd := exec.Command("netsh", "interface", "ipv6", "set", "dns", "name="+target, "source=static", "addr="+b.PrevIPv6Servers[0], "validate=no")
			hideWindow(cmd)
			v6Err := cmd.Run()
			for i := 1; i < len(b.PrevIPv6Servers); i++ {
				add := exec.Command("netsh", "interface", "ipv6", "add", "dns", "name="+target, "addr="+b.PrevIPv6Servers[i], fmt.Sprintf("index=%d", i+1), "validate=no")
				hideWindow(add)
				if err := add.Run(); err != nil && v6Err == nil {
					v6Err = err
				}
			}
			if v6Err != nil && b.InterfaceIndex > 0 {
				if list := formatPSServers(b.PrevIPv6Servers); list != "" {
					fb := exec.Command("powershell", "-NoProfile", "-Command",
						fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list))
					hideWindow(fb)
					_ = fb.Run()
				}
			}
		}
	}

	flushWindowsDNS()
	if b.backupPath != "" {
		_ = os.Remove(b.backupPath)
	}
	log.Printf("[dns] системный DNS интерфейса %q полностью восстановлен.", b.InterfaceAlias)
}

// RestoreSavedDNSIfPresent restores DNS ONLY if a valid persisted crash-recovery backup file exists.
// Returns true when a backup was found and restored; never resets adapters when no backup exists.
func RestoreSavedDNSIfPresent(backupPath string) bool {
	if strings.TrimSpace(backupPath) == "" {
		return false
	}
	b, err := loadDNSBackup(backupPath)
	if err != nil {
		return false
	}
	b.Restore()
	return true
}

// RestoreSavedDNS restores DNS from a persisted crash-recovery file (or resets the primary physical adapter to DHCP if missing).
func RestoreSavedDNS(backupPath string) error {
	if b, err := loadDNSBackup(backupPath); err == nil {
		b.Restore()
		return nil
	}
	// Fallback: detect primary non-VPN physical adapter and reset to DHCP if stuck on 127.0.0.1
	if idx, alias := netif.DetectPhysicalInterface(); idx > 0 {
		(&DNSBackup{
			InterfaceIndex: int(idx),
			InterfaceAlias: strings.TrimSpace(alias),
			IPv6Modified:   true,
			backupPath:     backupPath,
		}).Restore()
		return nil
	}
	ps := `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'tun|wintun|wireguard|warp|vpn|rfvpn|sing|tailscale|zerotier|radmin|tap|vethernet|wsl|hyper-v|docker|vmware|vmnet|virtualbox|vbox' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($rt) { [PSCustomObject]@{index=[int]$rt.InterfaceIndex; alias=[string]$rt.InterfaceAlias} | ConvertTo-Json -Compress }
`
	cmd := exec.Command("powershell", "-NoProfile", "-Command", ps)
	hideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	cleanOut := strings.TrimSpace(strings.TrimPrefix(string(out), "\ufeff"))
	var info primaryAdapterInfo
	if err := json.Unmarshal([]byte(cleanOut), &info); err != nil {
		return fmt.Errorf("parse primary adapter json: %w", err)
	}
	if info.Index <= 0 && strings.TrimSpace(info.Alias) == "" {
		return fmt.Errorf("primary network adapter not found")
	}
	(&DNSBackup{
		InterfaceIndex: info.Index,
		InterfaceAlias: strings.TrimSpace(info.Alias),
		IPv6Modified:   true,
		backupPath:     backupPath,
	}).Restore()
	return nil
}

// FlushWindowsDNS clears the Windows DNS client resolver cache instantly via dnsapi.dll
// (zero subprocess spawn), falling back to `ipconfig /flushdns` if unavailable.
func FlushWindowsDNS() {
	if procDnsFlushResolverCache.Find() == nil {
		if r1, _, _ := procDnsFlushResolverCache.Call(); r1 != 0 {
			return
		}
	}
	flushCmd := exec.Command("ipconfig", "/flushdns")
	hideWindow(flushCmd)
	_ = flushCmd.Run()
}

func flushWindowsDNS() {
	FlushWindowsDNS()
}

func saveDNSBackup(path string, b *DNSBackup) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, "kordon-dns-backup-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if procMoveFileExWDNS.Find() == nil {
		srcPtr, errSrc := syscall.UTF16PtrFromString(tmp)
		dstPtr, errDst := syscall.UTF16PtrFromString(path)
		if errSrc == nil && errDst == nil {
			if r1, _, callErr := procMoveFileExWDNS.Call(
				uintptr(unsafe.Pointer(srcPtr)),
				uintptr(unsafe.Pointer(dstPtr)),
				dnsMoveFileReplaceExisting|dnsMoveFileWriteThrough,
			); r1 != 0 {
				cleanup = false
				return nil
			} else {
				return callErr
			}
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func loadDNSBackup(path string) (*DNSBackup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b DNSBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	if b.InterfaceAlias == "" {
		return nil, fmt.Errorf("invalid dns backup")
	}
	b.backupPath = path
	return &b, nil
}
