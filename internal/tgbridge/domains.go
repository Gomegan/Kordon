package tgbridge

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const cfProxyDomainsURL = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"

// Default encoded CF proxy domains from Flowseal/tg-ws-proxy (decoded on startup via decodeCFDomain).
var defaultEncodedCFDomains = []string{
	"virkgj.com",
	"vmmzovy.com",
	"mkuosckvso.com",
	"zaewayzmplad.com",
	"twdmbzcm.com",
	"awzwsldi.com",
	"clngqrflngqin.com",
	"tjacxbqtj.com",
	"bxaxtxmrw.com",
	"dmohrsgmohcrwb.com",
	"vwbmtmoi.com",
	"khgrre.com",
	"ulihssf.com",
	"tmhqsdqmfpmk.com",
	"xwuwoqbm.com",
	"orgcnunpj.com",
	"zhkuldz.com",
	"zypoljnslxa.com",
	"efabnxaowuzs.com",
	"zaftuzsftqdq.com",
}

var dcDefaultIPs = map[int]string{
	1:   "149.154.175.50",
	2:   "149.154.167.51",
	3:   "149.154.175.100",
	4:   "149.154.167.91",
	5:   "149.154.171.5",
	203: "91.105.192.100",
}

// decodeCFDomain decodes Flowseal/tg-ws-proxy's Caesar-shifted .com -> .co.uk entries.
func decodeCFDomain(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, ".com") {
		return strings.ToLower(s)
	}
	stem := s[:len(s)-4]
	shift := 0
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			shift++
		}
	}
	var b strings.Builder
	b.Grow(len(stem) + 6)
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		switch {
		case c >= 'a' && c <= 'z':
			v := (int(c-'a') - shift) % 26
			if v < 0 {
				v += 26
			}
			b.WriteByte(byte('a' + v))
		case c >= 'A' && c <= 'Z':
			v := (int(c-'A') - shift) % 26
			if v < 0 {
				v += 26
			}
			b.WriteByte(byte('a' + v))
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(".co.uk")
	return b.String()
}

func isValidDomain(d string) bool {
	if len(d) < 4 || len(d) > 253 || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return false
	}
	// Reject IP literals and local hostnames (SSRF defense).
	if net.ParseIP(d) != nil || d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".internal") {
		return false
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return len(parts[len(parts)-1]) >= 2
}

// domainPool manages the active Cloudflare WebSocket bridge pool, sticky best domain per DC,
// and temporary cooldowns for timed-out domains.
type domainPool struct {
	mu           sync.RWMutex
	domains      []string
	bestPerDC    map[int]string
	cooldowns    map[string]time.Time
}

func newDomainPool() *domainPool {
	defs := make([]string, 0, len(defaultEncodedCFDomains))
	for _, enc := range defaultEncodedCFDomains {
		d := decodeCFDomain(enc)
		if isValidDomain(d) {
			defs = append(defs, d)
		}
	}
	return &domainPool{
		domains:   defs,
		bestPerDC: make(map[int]string, 8),
		cooldowns: make(map[string]time.Time, 16),
	}
}

func (p *domainPool) CandidatesForDC(dc int) []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	out := make([]string, 0, len(p.domains))
	best := p.bestPerDC[dc]
	if best != "" && now.After(p.cooldowns[best]) {
		out = append(out, best)
	}
	for _, d := range p.domains {
		if d == best {
			continue
		}
		if until, ok := p.cooldowns[d]; ok && now.Before(until) {
			continue
		}
		out = append(out, d)
	}
	// If everything happened to be on cooldown, return the full list anyway so we never stall.
	if len(out) == 0 {
		out = append(out, p.domains...)
	}
	return out
}

func (p *domainPool) MarkGood(dc int, domain string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bestPerDC[dc] = domain
	delete(p.cooldowns, domain)
}

func (p *domainPool) MarkBad(domain string, dur time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cooldowns[domain] = time.Now().Add(dur)
}

func (p *domainPool) RefreshFromGitHub(ctx context.Context) int {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cfProxyDomainsURL, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "Kordon-TGBridge/1.1")
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return 0
	}
	seen := make(map[string]bool)
	var fresh []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		d := decodeCFDomain(line)
		if isValidDomain(d) && !seen[d] {
			seen[d] = true
			fresh = append(fresh, d)
		}
	}
	if len(fresh) < 3 {
		return 0
	}
	p.mu.Lock()
	p.domains = fresh
	p.mu.Unlock()
	return len(fresh)
}
