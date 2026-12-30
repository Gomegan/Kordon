//go:build windows

package l3engine

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

var nrptPolicyKeyPaths = []string{
	`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
	`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`,
}

func scanNRPTConflicts(matchHost string, maxResults int) []NRPTMatch {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(matchHost)), ".")
	var out []NRPTMatch

	for _, basePath := range nrptPolicyKeyPaths {
		baseKey, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		subNames, err := baseKey.ReadSubKeyNames(-1)
		baseKey.Close()
		if err != nil {
			continue
		}

		for _, subName := range subNames {
			subKey, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath+`\`+subName, registry.QUERY_VALUE)
			if err != nil {
				continue
			}

			if cfgOpts, _, cerr := subKey.GetIntegerValue("ConfigOptions"); cerr == nil && cfgOpts&0x08 == 0 {
				subKey.Close()
				continue
			}

			var namespaces []string
			if nsList, _, nerr := subKey.GetStringsValue("Name"); nerr == nil && len(nsList) > 0 {
				namespaces = nsList
			} else if nsSingle, _, serr := subKey.GetStringValue("Name"); serr == nil && strings.TrimSpace(nsSingle) != "" {
				namespaces = []string{nsSingle}
			}

			servers, _, _ := subKey.GetStringValue("GenericDNSServers")
			if strings.TrimSpace(servers) == "" {
				if srvList, _, slerr := subKey.GetStringsValue("GenericDNSServers"); slerr == nil && len(srvList) > 0 {
					servers = strings.Join(srvList, ";")
				}
			}
			comment, _, _ := subKey.GetStringValue("Comment")
			subKey.Close()

			cleanServers := strings.TrimSpace(servers)
			if !parseNRPTServersIsExternal(cleanServers) {
				continue
			}
			for _, ns := range namespaces {
				cleanNS := strings.TrimSpace(ns)
				if cleanNS == "" {
					continue
				}
				if h != "" && !matchNRPTNamespace(h, cleanNS) {
					continue
				}
				out = append(out, NRPTMatch{
					Namespace: cleanNS,
					Servers:   cleanServers,
					Comment:   strings.TrimSpace(comment),
				})
				if maxResults > 0 && len(out) >= maxResults {
					return out
				}
				if h != "" {
					break
				}
			}
		}
	}
	return out
}

// DetectNRPTConflict inspects Windows NRPT registry policies read-only and returns the first rule
// redirecting host to a DNS server other than Kordon's loopback (127.0.0.1 / ::1).
func DetectNRPTConflict(host string) *NRPTMatch {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil
	}
	hits := scanNRPTConflicts(h, 1)
	if len(hits) == 0 {
		return nil
	}
	return &hits[0]
}

// ListNRPTConflicts returns up to 32 external Windows NRPT rules (read-only registry scan).
func ListNRPTConflicts() []NRPTMatch {
	return scanNRPTConflicts("", 32)
}
