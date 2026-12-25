//go:build !windows

package l3engine

// SystemDiagSnapshot holds read-only OS environment metadata for diagnostic reports.
type SystemDiagSnapshot struct {
	OSVersion           string
	WinDivertStartType  string
	WinINETProxyEnabled bool
	WinINETProxyServer  string
	AdapterDNSv4        string
}

// ReadSystemDiagSnapshot is a no-op outside Windows.
func ReadSystemDiagSnapshot(localIPv4 string) SystemDiagSnapshot {
	return SystemDiagSnapshot{}
}
