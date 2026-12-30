//go:build windows

package l3engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"kordon/internal/netif"
	"kordon/internal/winsys"
)

const (
	maxDNSBackupBytes = 64 << 10
	dnsNetshTimeout   = 3 * time.Second
	dnsPSTimeout      = 6 * time.Second
	dnsFlushTimeout   = 2 * time.Second
)

var (
	modDnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")

	dnsCmdRunner = defaultDNSCmdRunner
)

func defaultDNSCmdRunner(ctx context.Context, timeout time.Duration, exe string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, exe, args...)
	hideWindow(cmd)
	return cmd.CombinedOutput()
}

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

func (b *DNSBackup) netshTarget() (string, error) {
	if b == nil {
		return "", fmt.Errorf("nil dns backup")
	}
	if b.InterfaceIndex > 0 {
		return strconv.Itoa(b.InterfaceIndex), nil
	}
	alias := strings.TrimSpace(b.InterfaceAlias)
	if alias == "" || strings.ContainsAny(alias, "\"=`$;|\r\n") {
		return "", fmt.Errorf("invalid interface target %q", b.InterfaceAlias)
	}
	return alias, nil
}

type primaryAdapterInfo struct {
	Index   int    `json:"index"`
	Alias   string `json:"alias"`
	V4      string `json:"v4"`
	V6      string `json:"v6"`
	V6Bound bool   `json:"v6_bound"`
}

func parseValidDNSAddr(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

func formatPSDNSServers(servers []string) string {
	var quoted []string
	for _, s := range servers {
		if norm, ok := parseValidDNSAddr(s); ok {
			quoted = append(quoted, "'"+norm+"'")
		}
	}
	return strings.Join(quoted, ",")
}

// EnableLocalDNS points the active primary Windows network adapter's IPv4 DNS to 127.0.0.1
// (and IPv6 DNS to ::1 when IPv6 is bound on the adapter to prevent ISP IPv6 DNS leaks),
// persisting the pre-change configuration to backupPath before modifying Windows settings.
func EnableLocalDNS(backupPath string) (*DNSBackup, error) {
	return EnableLocalDNSWithOptions(backupPath, true)
}

// EnableLocalDNSWithOptions points the primary adapter's IPv4 DNS to 127.0.0.1,
// and points IPv6 DNS to ::1 only when allowIPv6 is true (i.e. [::1]:53 bound successfully)
// AND ms_tcpip6 is actually bound on the adapter. Fails closed if backup cannot be persisted.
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
    $rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'tun|wintun|wireguard|warp|vpn|rfvpn|sing-box|singbox|clash|mihomo|mullvad|proton|outline|tailscale|zerotier|radmin|tap|wsl|hyper-v|docker|vmware|vmnet|virtualbox|vbox|bluetooth|npcap' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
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
    $b6 = Get-NetAdapterBinding -InterfaceIndex $idx -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
    if ($b6 -and $b6.Enabled) { $v6Bound = $true }
} catch {}
[PSCustomObject]@{index=$idx; alias=$alias; v4=$v4; v6=$v6; v6_bound=$v6Bound} | ConvertTo-Json -Compress
`, prefIdx)
	out, err := dnsCmdRunner(context.Background(), dnsPSTimeout, winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-Command", ps)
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

	var backup *DNSBackup
	createdNewBackup := false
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
				if rerr := existing.Restore(); rerr != nil {
					log.Printf("[dns] предупреждение: не удалось восстановить старый адаптер %q: %v", existing.InterfaceAlias, rerr)
				}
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
			if norm, ok := parseValidDNSAddr(ip); ok && norm != "127.0.0.1" {
				prevV4 = append(prevV4, norm)
			}
		}
		for _, ip := range splitServers(info.V6) {
			if norm, ok := parseValidDNSAddr(ip); ok && norm != "::1" && !strings.HasPrefix(strings.ToLower(norm), "fec0:") {
				prevV6 = append(prevV6, norm)
			}
		}
		backup = &DNSBackup{
			InterfaceIndex:  info.Index,
			InterfaceAlias:  alias,
			PrevIPv4Servers: prevV4,
			PrevIPv6Servers: prevV6,
			backupPath:      backupPath,
		}
		createdNewBackup = true
	}

	// Fail closed: NEVER mutate OS DNS unless crash-recovery backup is durably persisted first.
	if backupPath != "" {
		if err := saveDNSBackup(backupPath, backup); err != nil {
			return nil, fmt.Errorf("persist DNS backup before switching adapter: %w", err)
		}
	}

	target, err := backup.netshTarget()
	if err != nil {
		if createdNewBackup && backupPath != "" {
			_ = os.Remove(backupPath)
		}
		return nil, err
	}
	netshExe := winsys.SystemBinary("netsh.exe")
	psExe := winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`)
	if outSet, err := dnsCmdRunner(context.Background(), dnsNetshTimeout, netshExe, "interface", "ipv4", "set", "dns", "name="+target, "source=static", "addr=127.0.0.1", "validate=no"); err != nil {
		if backup.InterfaceIndex > 0 {
			fbOut, fbErr := dnsCmdRunner(context.Background(), dnsPSTimeout, psExe, "-NoProfile", "-Command",
				fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses ('127.0.0.1')", backup.InterfaceIndex))
			if fbErr != nil {
				if createdNewBackup && backupPath != "" {
					_ = os.Remove(backupPath)
				}
				return nil, fmt.Errorf("set local IPv4 DNS on %q (idx=%d): %v (%s) | fallback: %v (%s)",
					alias, backup.InterfaceIndex, err, strings.TrimSpace(string(outSet)), fbErr, strings.TrimSpace(string(fbOut)))
			}
		} else {
			if createdNewBackup && backupPath != "" {
				_ = os.Remove(backupPath)
			}
			return nil, fmt.Errorf("set local IPv4 DNS on %q: %v (%s)", alias, err, strings.TrimSpace(string(outSet)))
		}
	}

	// Only point IPv6 DNS to ::1 when [::1]:53 bound, ms_tcpip6 is enabled, AND updated backup persists cleanly.
	if allowIPv6 && info.V6Bound {
		prevMod := backup.IPv6Modified
		backup.IPv6Modified = true
		savedOK := true
		if backupPath != "" {
			if serr := saveDNSBackup(backupPath, backup); serr != nil {
				log.Printf("[dns] предупреждение: не удалось обновить бэкап для IPv6 (%v) — IPv6 DNS не изменён", serr)
				backup.IPv6Modified = prevMod
				savedOK = false
			}
		}
		if savedOK {
			if _, err := dnsCmdRunner(context.Background(), dnsNetshTimeout, netshExe, "interface", "ipv6", "set", "dns", "name="+target, "source=static", "addr=::1", "validate=no"); err != nil {
				backup.IPv6Modified = prevMod
				if backupPath != "" {
					_ = saveDNSBackup(backupPath, backup)
				}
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

// Restore reverts the adapter's IPv4 and IPv6 DNS settings back to DHCP or previously configured static servers.
// Deletes the crash-recovery backup file ONLY when restoration succeeds cleanly.
func (b *DNSBackup) Restore() error {
	return b.restoreImpl(context.Background(), true)
}

// RestoreFast restores DNS using bounded netsh calls only (never cold-starting powershell.exe)
// so WM_ENDSESSION stays well within Windows' shutdown timeout. If netsh fails, the backup file is
// preserved on disk so the next boot recovers cleanly.
func (b *DNSBackup) RestoreFast(ctx context.Context) error {
	return b.restoreImpl(ctx, false)
}

func (b *DNSBackup) restoreImpl(ctx context.Context, allowPowerShell bool) error {
	if b == nil || (b.InterfaceAlias == "" && b.InterfaceIndex <= 0) {
		return nil
	}
	target, err := b.netshTarget()
	if err != nil {
		return err
	}
	netshExe := winsys.SystemBinary("netsh.exe")
	psExe := winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`)

	var errs []error
	if len(b.PrevIPv4Servers) == 0 {
		if _, err := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv4", "set", "dns", "name="+target, "source=dhcp"); err != nil {
			if allowPowerShell && b.InterfaceIndex > 0 {
				if _, fbErr := dnsCmdRunner(ctx, dnsPSTimeout, psExe, "-NoProfile", "-Command",
					fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", b.InterfaceIndex)); fbErr != nil {
					errs = append(errs, fmt.Errorf("restore ipv4 dhcp on %q: %w (fallback: %v)", b.InterfaceAlias, err, fbErr))
				}
			} else {
				errs = append(errs, fmt.Errorf("restore ipv4 dhcp on %q: %w", b.InterfaceAlias, err))
			}
		}
	} else {
		_, v4Err := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv4", "set", "dns", "name="+target, "source=static", "addr="+b.PrevIPv4Servers[0], "validate=no")
		for i := 1; i < len(b.PrevIPv4Servers); i++ {
			if _, addErr := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv4", "add", "dns", "name="+target, "addr="+b.PrevIPv4Servers[i], fmt.Sprintf("index=%d", i+1), "validate=no"); addErr != nil && v4Err == nil {
				v4Err = addErr
			}
		}
		if v4Err != nil {
			if allowPowerShell && b.InterfaceIndex > 0 {
				if list := formatPSDNSServers(b.PrevIPv4Servers); list != "" {
					if _, fbErr := dnsCmdRunner(ctx, dnsPSTimeout, psExe, "-NoProfile", "-Command",
						fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list)); fbErr != nil {
						errs = append(errs, fmt.Errorf("restore ipv4 static on %q: %w (fallback: %v)", b.InterfaceAlias, v4Err, fbErr))
					}
				} else {
					errs = append(errs, fmt.Errorf("restore ipv4 static on %q: %w", b.InterfaceAlias, v4Err))
				}
			} else {
				errs = append(errs, fmt.Errorf("restore ipv4 static on %q: %w", b.InterfaceAlias, v4Err))
			}
		}
	}

	if b.IPv6Modified {
		if len(b.PrevIPv6Servers) == 0 {
			if _, err := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv6", "set", "dns", "name="+target, "source=dhcp"); err != nil {
				if _, derr := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv6", "delete", "dnsservers", "name="+target, "address=all", "validate=no"); derr != nil {
					if allowPowerShell && b.InterfaceIndex > 0 {
						// ResetServerAddresses resets BOTH IPv4 and IPv6; re-apply static IPv4 right after if present.
						_, fbErr := dnsCmdRunner(ctx, dnsPSTimeout, psExe, "-NoProfile", "-Command",
							fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", b.InterfaceIndex))
						if list := formatPSDNSServers(b.PrevIPv4Servers); list != "" {
							_, reErr := dnsCmdRunner(ctx, dnsPSTimeout, psExe, "-NoProfile", "-Command",
								fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list))
							if reErr != nil && fbErr == nil {
								fbErr = reErr
							}
						}
						if fbErr != nil {
							errs = append(errs, fmt.Errorf("restore ipv6 dhcp on %q: %w (fallback: %v)", b.InterfaceAlias, derr, fbErr))
						}
					} else {
						errs = append(errs, fmt.Errorf("restore ipv6 dhcp on %q: %w", b.InterfaceAlias, derr))
					}
				}
			}
		} else {
			_, v6Err := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv6", "set", "dns", "name="+target, "source=static", "addr="+b.PrevIPv6Servers[0], "validate=no")
			for i := 1; i < len(b.PrevIPv6Servers); i++ {
				if _, addErr := dnsCmdRunner(ctx, dnsNetshTimeout, netshExe, "interface", "ipv6", "add", "dns", "name="+target, "addr="+b.PrevIPv6Servers[i], fmt.Sprintf("index=%d", i+1), "validate=no"); addErr != nil && v6Err == nil {
					v6Err = addErr
				}
			}
			if v6Err != nil {
				if allowPowerShell && b.InterfaceIndex > 0 {
					if list := formatPSDNSServers(b.PrevIPv6Servers); list != "" {
						if _, fbErr := dnsCmdRunner(ctx, dnsPSTimeout, psExe, "-NoProfile", "-Command",
							fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)", b.InterfaceIndex, list)); fbErr != nil {
							errs = append(errs, fmt.Errorf("restore ipv6 static on %q: %w (fallback: %v)", b.InterfaceAlias, v6Err, fbErr))
						}
					} else {
						errs = append(errs, fmt.Errorf("restore ipv6 static on %q: %w", b.InterfaceAlias, v6Err))
					}
				} else {
					errs = append(errs, fmt.Errorf("restore ipv6 static on %q: %w", b.InterfaceAlias, v6Err))
				}
			}
		}
	}

	flushWindowsDNS()

	if len(errs) > 0 {
		joined := errors.Join(errs...)
		log.Printf("[dns] предупреждение: восстановление DNS интерфейса %q завершилось с ошибкой (бэкап СОХРАНЁН на диске для повторного отката): %v", b.InterfaceAlias, joined)
		return joined
	}
	if b.backupPath != "" {
		if rerr := os.Remove(b.backupPath); rerr != nil && !os.IsNotExist(rerr) {
			log.Printf("[dns] предупреждение: DNS восстановлен, но не удалось удалить файл бэкапа %q: %v", b.backupPath, rerr)
		}
	}
	log.Printf("[dns] системный DNS интерфейса %q полностью восстановлен.", b.InterfaceAlias)
	return nil
}

// RestoreSavedDNSIfPresent restores DNS ONLY if a valid persisted crash-recovery backup file exists.
// Never resets custom static DNS adapters to DHCP when no backup exists.
func RestoreSavedDNSIfPresent(backupPath string) bool {
	if strings.TrimSpace(backupPath) == "" {
		return false
	}
	b, err := loadDNSBackup(backupPath)
	if err != nil {
		return false
	}
	return b.Restore() == nil
}

// RestoreSavedDNSIfPresentErr is like RestoreSavedDNSIfPresent but returns restore errors explicitly.
func RestoreSavedDNSIfPresentErr(backupPath string) (bool, error) {
	if strings.TrimSpace(backupPath) == "" {
		return false, nil
	}
	b, err := loadDNSBackup(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, b.Restore()
}

// RestoreSavedDNS restores DNS from a persisted crash-recovery file (or resets the primary physical adapter to DHCP if missing).
func RestoreSavedDNS(backupPath string) error {
	if b, err := loadDNSBackup(backupPath); err == nil {
		return b.Restore()
	}
	// Fallback (explicit -restore-dns recovery only): detect primary non-VPN physical adapter and reset to DHCP.
	if idx, alias := netif.DetectPhysicalInterface(); idx > 0 {
		return (&DNSBackup{
			InterfaceIndex: int(idx),
			InterfaceAlias: strings.TrimSpace(alias),
			IPv6Modified:   true,
			backupPath:     backupPath,
		}).Restore()
	}
	ps := `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$rt = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -notmatch 'tun|wintun|wireguard|warp|vpn|rfvpn|sing-box|singbox|clash|mihomo|mullvad|proton|outline|tailscale|zerotier|radmin|tap|wsl|hyper-v|docker|vmware|vmnet|virtualbox|vbox|bluetooth|npcap' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($rt) { [PSCustomObject]@{index=[int]$rt.InterfaceIndex; alias=[string]$rt.InterfaceAlias} | ConvertTo-Json -Compress }
`
	out, err := dnsCmdRunner(context.Background(), dnsPSTimeout, winsys.SystemBinary(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-Command", ps)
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
	return (&DNSBackup{
		InterfaceIndex: info.Index,
		InterfaceAlias: strings.TrimSpace(info.Alias),
		IPv6Modified:   true,
		backupPath:     backupPath,
	}).Restore()
}

// FlushWindowsDNS clears the Windows DNS client resolver cache instantly via dnsapi.dll
// (zero subprocess spawn), falling back to `ipconfig.exe /flushdns` if unavailable.
func FlushWindowsDNS() {
	if procDnsFlushResolverCache.Find() == nil {
		if r1, _, _ := procDnsFlushResolverCache.Call(); r1 != 0 {
			return
		}
	}
	_, _ = dnsCmdRunner(context.Background(), dnsFlushTimeout, winsys.SystemBinary("ipconfig.exe"), "/flushdns")
}

func flushWindowsDNS() {
	FlushWindowsDNS()
}

func saveDNSBackup(path string, b *DNSBackup) error {
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return winsys.AtomicWriteDurable(path, raw, 0o600)
}

func loadDNSBackup(path string) (*DNSBackup, error) {
	raw, err := winsys.ReadFileBoundedNoReparse(path, maxDNSBackupBytes)
	if err != nil {
		return nil, err
	}
	var b DNSBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	if strings.TrimSpace(b.InterfaceAlias) == "" {
		return nil, fmt.Errorf("invalid dns backup: empty interface alias")
	}
	b.backupPath = path
	return &b, nil
}
