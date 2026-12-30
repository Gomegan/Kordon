package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kordon/internal/netif"
)

const (
	TypeA     uint16 = 1
	TypeAAAA  uint16 = 28
	TypeHTTPS uint16 = 65

	classIN uint16 = 1

	svcbKeyIPv4Hint uint16 = 4
	svcbKeyECH      uint16 = 5

	maxResolverCacheEntries = 4096
	maxResolverBadIPs       = 2048

	twitchCleanCacheTTL     = 25 * time.Minute
	twitchCleanCacheMaxSize = 128
	twitchCleanReplyTTL     = 30
)

type twitchCleanEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

// ResolveResult holds resolved IPs and optional ECH config from HTTPS RR (Type 65).
type ResolveResult struct {
	IPs        []net.IP
	ECHConfigs []byte
	ExpiresAt  time.Time
	Source     string // "doh", "system", "literal"
}

// Resolver is a built-in DoH + ECH (Type 65) + IP-rotation resolver.
// It avoids ISP DNS poisoning by connecting directly to bootstrap DoH IPs.
type Resolver struct {
	client                *http.Client
	upstreams             []dohUpstream
	robloxUpstreams       []dohUpstream
	twitchCDNUpstreams    []dohUpstream
	DisableSystemFallback atomic.Bool // set true when local DNS server runs on 127.0.0.1:53 to prevent self-loop

	mu          sync.RWMutex
	cache       map[string]*ResolveResult
	badIPs      map[string]time.Time // "host|ip" -> cooldown expiry
	twitchClean map[string]twitchCleanEntry
	cbFails     map[string]int
	cbUntil     map[string]time.Time
	sysResolver *net.Resolver
	boundIfIdx  atomic.Uint32
}

type dohUpstream struct {
	name       string
	url        string
	serverName string
}

// NewResolver initializes a DoH resolver with direct bootstrap IP endpoints.
func NewResolver() *Resolver {
	r := &Resolver{
		upstreams: []dohUpstream{
			// Google DoH supports EDNS Client Subnet (ECS) so game GeoDNS (Epic/Fortnite, Steam, YouTube GGC)
			// returns the physically closest EU datacenter (e.g. Frankfurt ~60ms instead of London ~110ms)!
			{name: "google", url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
			{name: "quad9", url: "https://9.9.9.9/dns-query", serverName: "dns.quad9.net"},
			{name: "cloudflare", url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
		},
		robloxUpstreams:    append([]dohUpstream(nil), robloxNoECSUpstreams...),
		twitchCDNUpstreams: append([]dohUpstream(nil), defaultTwitchCDNUpstreams...),
		cache:              make(map[string]*ResolveResult),
		badIPs:             make(map[string]time.Time),
		twitchClean:        make(map[string]twitchCleanEntry),
		cbFails:            make(map[string]int),
		cbUntil:            make(map[string]time.Time),
		sysResolver:        net.DefaultResolver,
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{
				Timeout:   2500 * time.Millisecond,
				KeepAlive: 30 * time.Second,
				Control:   netif.ControlBindPublicDial(r.boundIfIdx.Load()),
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: 2500 * time.Millisecond,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	r.client = &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return r
}

// CloseIdleConnections evicts pooled HTTP/2 DoH connections (called after NIC switches or sleep resume).
func (r *Resolver) CloseIdleConnections() {
	if r == nil || r.client == nil {
		return
	}
	if tr, ok := r.client.Transport.(*http.Transport); ok && tr != nil {
		tr.CloseIdleConnections()
	}
}

// SetBoundIfIndex pins outbound public DoH and UDP:53 lookups strictly to ifIdx (0 disables pinning)
// and evicts stale pooled HTTP/2 connections whenever the bound NIC changes.
func (r *Resolver) SetBoundIfIndex(ifIdx uint32) {
	if r == nil {
		return
	}
	if prev := r.boundIfIdx.Swap(ifIdx); prev != ifIdx {
		r.mu.Lock()
		clear(r.cache)
		clear(r.badIPs)
		clear(r.twitchClean)
		clear(r.cbFails)
		clear(r.cbUntil)
		r.mu.Unlock()
		r.CloseIdleConnections()
	}
}

// BoundIfIndex returns the currently pinned physical NIC interface index (0 if unset).
func (r *Resolver) BoundIfIndex() uint32 {
	if r == nil {
		return 0
	}
	return r.boundIfIdx.Load()
}

func (r *Resolver) dohUpstreamsSnapshot() []dohUpstream {
	r.mu.RLock()
	out := make([]dohUpstream, len(r.upstreams))
	copy(out, r.upstreams)
	r.mu.RUnlock()
	return out
}

func isSinkholedOrInvalidPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 ||
			(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) ||
			v4[0] >= 240 {
			return true
		}
	}
	return false
}

// ProbeAndRankUpstreams probes all default DoH upstreams in parallel against example.com,
// rejects dead/non-zero-rcode/sinkholed answers, keeps Google ECS first if within +80ms of
// the fastest healthy upstream, and pushes dead/sinkholed upstreams strictly to the end.
func (r *Resolver) ProbeAndRankUpstreams(ctx context.Context) {
	if r == nil {
		return
	}
	orig := r.dohUpstreamsSnapshot()
	if len(orig) <= 1 {
		return
	}
	qA, err := encodeDNSQuery("example.com", TypeA)
	if err != nil {
		return
	}

	type probeRes struct {
		idx    int
		up     dohUpstream
		ok     bool
		latMs  int64
		reason string
	}
	results := make([]probeRes, len(orig))
	var wg sync.WaitGroup
	for i, up := range orig {
		wg.Add(1)
		go func(idx int, u dohUpstream) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			start := time.Now()
			resp, derr := r.doDoHPost(pCtx, u.url, qA)
			lat := max(int64(1), time.Since(start).Milliseconds())
			pr := probeRes{idx: idx, up: u, latMs: lat}
			if derr != nil || len(resp) < 12 {
				pr.reason = "err"
				results[idx] = pr
				return
			}
			if resp[3]&0x0F != 0 {
				pr.reason = fmt.Sprintf("rcode=%d", resp[3]&0x0F)
				results[idx] = pr
				return
			}
			ips, _, perr := decodeDNSResponse(resp)
			if perr != nil || len(ips) == 0 {
				pr.reason = "empty"
				results[idx] = pr
				return
			}
			for _, ip := range ips {
				if isSinkholedOrInvalidPublicIP(ip) {
					pr.reason = "sinkhole:" + ip.String()
					results[idx] = pr
					return
				}
			}
			pr.ok = true
			results[idx] = pr
		}(i, up)
	}
	wg.Wait()

	var fastestHealthy int64 = -1
	anyBad := false
	for _, pr := range results {
		if pr.ok {
			if fastestHealthy < 0 || pr.latMs < fastestHealthy {
				fastestHealthy = pr.latMs
			}
		} else {
			anyBad = true
		}
	}
	if fastestHealthy < 0 {
		// Keep original order if every probe failed (e.g. offline boot).
		return
	}

	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.ok != b.ok {
			return a.ok
		}
		if !a.ok {
			return a.idx < b.idx
		}
		aGooglePref := a.up.name == "google" && a.latMs <= fastestHealthy+80
		bGooglePref := b.up.name == "google" && b.latMs <= fastestHealthy+80
		if aGooglePref != bGooglePref {
			return aGooglePref
		}
		if a.latMs != b.latMs {
			return a.latMs < b.latMs
		}
		return a.idx < b.idx
	})

	ranked := make([]dohUpstream, len(results))
	changed := false
	parts := make([]string, 0, len(results))
	for i, pr := range results {
		ranked[i] = pr.up
		if pr.up.name != orig[i].name || pr.up.url != orig[i].url {
			changed = true
		}
		if pr.ok {
			parts = append(parts, fmt.Sprintf("%s=%dms", pr.up.name, pr.latMs))
		} else {
			parts = append(parts, fmt.Sprintf("%s=FAIL(%s)", pr.up.name, pr.reason))
		}
	}

	r.mu.Lock()
	r.upstreams = ranked
	r.mu.Unlock()

	if changed || anyBad {
		log.Printf("[dns] DoH проба: %s", strings.Join(parts, ", "))
	}
}

// MarkIPFailed penalizes an IP for a given host so subsequent retries rotate to another CDN IP.
func (r *Resolver) MarkIPFailed(host string, ip net.IP) {
	if ip == nil {
		return
	}
	key := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".") + "|" + ip.String()
	now := time.Now()
	r.mu.Lock()
	if len(r.badIPs) >= maxResolverBadIPs {
		for k, exp := range r.badIPs {
			if !now.Before(exp) {
				delete(r.badIPs, k)
			}
		}
		if len(r.badIPs) >= maxResolverBadIPs {
			for k := range r.badIPs {
				delete(r.badIPs, k)
				if len(r.badIPs) <= maxResolverBadIPs/2 {
					break
				}
			}
		}
	}
	r.badIPs[key] = now.Add(3 * time.Minute)
	r.mu.Unlock()
}

// Resolve returns ordered healthy IPs (with penalized IPs pushed to the back) and optional ECH configs.
func (r *Resolver) Resolve(ctx context.Context, host string, useSystemOnly bool) (*ResolveResult, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return nil, errors.New("empty hostname")
	}

	if ip := net.ParseIP(host); ip != nil {
		return &ResolveResult{
			IPs:       []net.IP{ip},
			ExpiresAt: time.Now().Add(24 * time.Hour),
			Source:    "literal",
		}, nil
	}

	if useSystemOnly {
		return r.resolveSystem(ctx, host)
	}

	now := time.Now()
	r.mu.RLock()
	cached, ok := r.cache[host]
	r.mu.RUnlock()
	if ok && now.Before(cached.ExpiresAt) && len(cached.IPs) > 0 {
		return r.orderIPs(host, cached), nil
	}

	lookupCtx, lookupCancel := context.WithTimeout(ctx, 4*time.Second)
	defer lookupCancel()

	res, err := r.resolveDoH(lookupCtx, host)
	if err != nil || res == nil || len(res.IPs) == 0 {
		// Prevent recursive self-loop back into 127.0.0.1:53 while LocalServer owns system DNS.
		if r.DisableSystemFallback.Load() {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("doh returned no IP addresses for %s", host)
		}
		// Graceful fallback to system resolver only when LocalServer is not running.
		sysRes, sysErr := r.resolveSystem(lookupCtx, host)
		if sysErr != nil {
			if err != nil {
				return nil, fmt.Errorf("doh failed (%v) and system dns failed (%w)", err, sysErr)
			}
			return nil, sysErr
		}
		res = sysRes
	}

	pruneNow := time.Now()
	r.mu.Lock()
	if len(r.cache) >= maxResolverCacheEntries {
		for k, ent := range r.cache {
			if ent == nil || !pruneNow.Before(ent.ExpiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= maxResolverCacheEntries {
			for k := range r.cache {
				delete(r.cache, k)
				if len(r.cache) <= maxResolverCacheEntries/2 {
					break
				}
			}
		}
	}
	r.cache[host] = res
	r.mu.Unlock()

	return r.orderIPs(host, res), nil
}

func (r *Resolver) orderIPs(host string, res *ResolveResult) *ResolveResult {
	now := time.Now()
	healthy := make([]net.IP, 0, len(res.IPs))
	penalized := make([]net.IP, 0)

	r.mu.RLock()
	for _, ip := range res.IPs {
		key := host + "|" + ip.String()
		if exp, bad := r.badIPs[key]; bad && now.Before(exp) {
			penalized = append(penalized, ip)
		} else {
			healthy = append(healthy, ip)
		}
	}
	r.mu.RUnlock()

	ordered := append(healthy, penalized...)
	return &ResolveResult{
		IPs:        ordered,
		ECHConfigs: res.ECHConfigs,
		ExpiresAt:  res.ExpiresAt,
		Source:     res.Source,
	}
}

func (r *Resolver) resolveSystem(ctx context.Context, host string) (*ResolveResult, error) {
	addrs, err := r.sysResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			ips = append(ips, v4)
		}
	}
	if len(ips) == 0 {
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses for %s", host)
	}
	return &ResolveResult{
		IPs:       ips,
		ExpiresAt: time.Now().Add(2 * time.Minute),
		Source:    "system",
	}, nil
}

var metaNoECSUpstreams = []dohUpstream{
	// ControlD unfiltered (p0) direct bootstrap IP returns clean Meta 57.144.222.x (~24ms) instead of
	// RKN-blackholed 31.13.0.0/16 (Google ECS) or 157.240.205.0/24 (intermittently returned by Cloudflare RU/PL POPs).
	{name: "controld", url: "https://76.76.2.11/p0", serverName: "freedns.controld.com"},
	{name: "cloudflare", url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
	{name: "cloudflare2", url: "https://1.0.0.1/dns-query", serverName: "cloudflare-dns.com"},
	{name: "quad9", url: "https://9.9.9.9/dns-query", serverName: "dns.quad9.net"},
	{name: "google", url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
}

var metaDomains = []string{
	"instagram.com",
	"cdninstagram.com",
	"fbcdn.net",
	"facebook.com",
	"fb.com",
	"fbsbx.com",
	"threads.net",
	"threads.com",
	"meta.com",
}

func isMetaDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, dom := range metaDomains {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

// isBlackholedMetaIP detects Meta IPv4 prefixes widely TCP-SYN blackholed on Russian ISPs
// (legacy 31.13.0.0/16 Russian/Stockholm POPs and 157.240.205.0/24 Warsaw/Moscow peering POP).
func isBlackholedMetaIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return (v4[0] == 31 && v4[1] == 13) || (v4[0] == 157 && v4[1] == 240 && v4[2] == 205)
}

func allBlackholedMetaIPs(ips []net.IP) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isBlackholedMetaIP(ip) {
			return false
		}
	}
	return true
}

var robloxNoECSUpstreams = []dohUpstream{
	// Quad9 & ControlD unfiltered (p0) avoid RU ECS / Moscow POP GeoDNS on rbxcdn.com
	// where Google 8.8.8.8 and Cloudflare DME return tr.rbxcdn.com -> trns1.rbxcdn.com with 0 A records.
	{name: "quad9", url: "https://9.9.9.9/dns-query", serverName: "dns.quad9.net"},
	{name: "controld", url: "https://76.76.2.11/p0", serverName: "freedns.controld.com"},
	{name: "controld2", url: "https://76.76.10.11/p0", serverName: "freedns.controld.com"},
	{name: "cloudflare", url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
	{name: "google", url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
}

func isRobloxCDNDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "rbxcdn.com" || strings.HasSuffix(h, ".rbxcdn.com")
}

// isRobloxThumbnailAlias matches tr.rbxcdn.com and its direct CNAME target trns1.rbxcdn.com,
// which return empty A records under RU ECS on Google/Cloudflare and can safely fall back to traws.rbxcdn.com.
func isRobloxThumbnailAlias(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "tr.rbxcdn.com" || h == "trns1.rbxcdn.com"
}

func allUnspecifiedIPs(ips []net.IP) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if ip != nil && !ip.IsUnspecified() {
			return false
		}
	}
	return true
}

func filterNonUnspecifiedIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip != nil && !ip.IsUnspecified() {
			out = append(out, ip)
		}
	}
	return out
}

var defaultTwitchCDNUpstreams = []dohUpstream{
	// ControlD p0 & Quad9 steer *.cloudfront.hls.ttvnw.net to clean CloudFront blocks (3.164.*, 3.174.*)
	// at 3-6 MB/s instead of throttled legacy blocks (13.249.*, 65.9.*, 143.204.*, 108.157.214.*).
	{name: "controld", url: "https://76.76.2.11/p0", serverName: "freedns.controld.com"},
	{name: "controld2", url: "https://76.76.10.11/p0", serverName: "freedns.controld.com"},
	{name: "quad9", url: "https://9.9.9.9/dns-query", serverName: "dns.quad9.net"},
	{name: "cloudflare", url: "https://1.1.1.1/dns-query", serverName: "cloudflare-dns.com"},
	{name: "google", url: "https://8.8.8.8/dns-query", serverName: "dns.google"},
}

func isTwitchVideoCDNDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return strings.HasSuffix(h, ".hls.ttvnw.net")
}

// isThrottledTwitchCloudFrontIP flags legacy AWS CloudFront IPv4 prefixes proven severely throttled
// on Russian ISPs during live 1080p60 HLS fetches (while preserving fast 108.157.229.*, 3.164.*, 3.174.*).
func isThrottledTwitchCloudFrontIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return (v4[0] == 13 && v4[1] == 249) ||
		(v4[0] == 65 && v4[1] == 9) ||
		(v4[0] == 143 && v4[1] == 204) ||
		(v4[0] == 108 && v4[1] == 157 && v4[2] == 214)
}

func allThrottledTwitchCloudFrontIPs(ips []net.IP) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !isThrottledTwitchCloudFrontIP(ip) {
			return false
		}
	}
	return true
}

func filterCleanTwitchCloudFrontIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		v4 := ip.To4()
		if v4 == nil || isThrottledTwitchCloudFrontIP(v4) {
			continue
		}
		cp := make(net.IP, len(v4))
		copy(cp, v4)
		out = append(out, cp)
	}
	return out
}

func (r *Resolver) rememberTwitchCleanIPs(host string, ips []net.IP) {
	if r == nil {
		return
	}
	clean := filterCleanTwitchCloudFrontIPs(ips)
	if len(clean) == 0 {
		return
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return
	}
	now := time.Now()
	r.mu.Lock()
	if r.twitchClean == nil {
		r.twitchClean = make(map[string]twitchCleanEntry)
	}
	if len(r.twitchClean) >= twitchCleanCacheMaxSize {
		for k, ent := range r.twitchClean {
			if !now.Before(ent.expiresAt) {
				delete(r.twitchClean, k)
			}
		}
		if len(r.twitchClean) >= twitchCleanCacheMaxSize {
			for k := range r.twitchClean {
				delete(r.twitchClean, k)
				if len(r.twitchClean) <= twitchCleanCacheMaxSize/2 {
					break
				}
			}
		}
	}
	r.twitchClean[key] = twitchCleanEntry{
		ips:       clean,
		expiresAt: now.Add(twitchCleanCacheTTL),
	}
	r.mu.Unlock()
}

func (r *Resolver) getTwitchCleanIPs(host string) []net.IP {
	if r == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return nil
	}
	now := time.Now()
	r.mu.RLock()
	ent, ok := r.twitchClean[key]
	r.mu.RUnlock()
	if !ok || !now.Before(ent.expiresAt) || len(ent.ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ent.ips))
	for i, ip := range ent.ips {
		cp := make(net.IP, len(ip))
		copy(cp, ip)
		out[i] = cp
	}
	return out
}

// upstreamsForHost returns clean No-ECS DoH upstreams for Meta (ControlD p0 -> Cloudflare -> Quad9 -> Google),
// Twitch HLS video CDNs (ControlD p0 -> Quad9 -> Cloudflare -> Google), and Roblox CDN (Quad9 -> ControlD p0 -> Cloudflare -> Google)
// so they avoid blackholed Meta POPs, throttled legacy CloudFront blocks, and empty-A rbxcdn.com RU-ECS responses,
// while keeping Google ECS first for games and YouTube GeoDNS.
func (r *Resolver) upstreamsForHost(host string) []dohUpstream {
	if isMetaDomain(host) {
		return metaNoECSUpstreams
	}
	if isTwitchVideoCDNDomain(host) {
		if len(r.twitchCDNUpstreams) > 0 {
			return r.twitchCDNUpstreams
		}
		return defaultTwitchCDNUpstreams
	}
	if isRobloxCDNDomain(host) {
		if len(r.robloxUpstreams) > 0 {
			return r.robloxUpstreams
		}
		return robloxNoECSUpstreams
	}
	return r.dohUpstreamsSnapshot()
}

// trawsFallbackUpstreams returns Roblox CDN upstreams in reverse order so Google/Cloudflare
// (which resolve traws.rbxcdn.com cleanly even if Quad9/ControlD are unreachable) are tried first.
func (r *Resolver) trawsFallbackUpstreams() []dohUpstream {
	src := r.upstreamsForHost("traws.rbxcdn.com")
	out := make([]dohUpstream, len(src))
	for i := range src {
		out[i] = src[len(src)-1-i]
	}
	return out
}

const (
	robloxThumbnailAkamaiHost      = "trak.rbxcdn.com"
	robloxThumbnailAWSFallbackHost = "traws.rbxcdn.com"
)

func (r *Resolver) resolveDoH(ctx context.Context, host string) (*ResolveResult, error) {
	if isRobloxThumbnailAlias(host) {
		if akRes, akErr := r.resolveDoHWithUpstreams(ctx, robloxThumbnailAkamaiHost, r.upstreamsForHost(robloxThumbnailAkamaiHost)); akErr == nil && akRes != nil && len(akRes.IPs) > 0 {
			akRes.Source += "+trak"
			return akRes, nil
		}
	}
	res, err := r.resolveDoHWithUpstreams(ctx, host, r.upstreamsForHost(host))
	if (err != nil || res == nil || len(res.IPs) == 0) && isRobloxThumbnailAlias(host) {
		if fbRes, fbErr := r.resolveDoHWithUpstreams(ctx, robloxThumbnailAWSFallbackHost, r.trawsFallbackUpstreams()); fbErr == nil && fbRes != nil && len(fbRes.IPs) > 0 {
			fbRes.Source += "+traws"
			return fbRes, nil
		}
	}
	return res, err
}

func (r *Resolver) resolveDoHWithUpstreams(ctx context.Context, host string, upstreams []dohUpstream) (*ResolveResult, error) {
	return r.resolveDoHCore(ctx, host, upstreams, true)
}

func (r *Resolver) resolveDoHAOnly(ctx context.Context, host string, upstreams []dohUpstream) (*ResolveResult, error) {
	return r.resolveDoHCore(ctx, host, upstreams, false)
}

// ResolveDoHOnlyIPv4 queries configured DoH upstreams directly (strictly skipping system DNS
// and rejecting loopback, private, link-local, unspecified, or sinkholed IPs) so local loopback
// relays can never self-loop.
func (r *Resolver) ResolveDoHOnlyIPv4(ctx context.Context, host string) ([]net.IP, error) {
	if r == nil {
		return nil, errors.New("nil resolver")
	}
	norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if norm == "" {
		return nil, errors.New("empty hostname")
	}
	res, err := r.resolveDoHAOnly(ctx, norm, r.upstreamsForHost(norm))
	if err != nil {
		return nil, err
	}
	if res == nil || len(res.IPs) == 0 {
		return nil, fmt.Errorf("no DoH IPv4 records for %s", norm)
	}
	seen := make(map[string]struct{}, len(res.IPs))
	out := make([]net.IP, 0, len(res.IPs))
	for _, ip := range res.IPs {
		v4 := ip.To4()
		if v4 == nil || isSinkholedOrInvalidPublicIP(v4) {
			continue
		}
		key := v4.String()
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		cp := make(net.IP, len(v4))
		copy(cp, v4)
		out = append(out, cp)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no public IPv4 records from DoH for %s", norm)
	}
	return out, nil
}

func (r *Resolver) resolveDoHCore(ctx context.Context, host string, upstreams []dohUpstream, fetchHTTPS bool) (*ResolveResult, error) {
	if len(upstreams) == 0 {
		return nil, errors.New("no doh upstreams configured")
	}
	qA, err := encodeDNSQuery(host, TypeA)
	if err != nil {
		return nil, err
	}
	var qHTTPS []byte
	if fetchHTTPS {
		qHTTPS, err = encodeDNSQuery(host, TypeHTTPS)
		if err != nil {
			return nil, err
		}
	}

	metaHost := isMetaDomain(host)
	twitchCDNHost := isTwitchVideoCDNDomain(host)
	orderedUpstreams := r.filterCircuitBreakerUpstreams(upstreams)
	var fallbackRes *ResolveResult
	var lastErr error
	for _, up := range orderedUpstreams {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		upCtx, upCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		respA, errA := r.doDoHPost(upCtx, up.url, qA)
		if errA != nil {
			upCancel()
			r.recordUpstreamResult(up.url, false)
			lastErr = errA
			continue
		}
		r.recordUpstreamResult(up.url, true)
		if len(respA) < 12 {
			upCancel()
			lastErr = errors.New("truncated doh response")
			continue
		}
		if rcode := respA[3] & 0x0F; rcode != 0 {
			upCancel()
			lastErr = fmt.Errorf("doh rcode %d from %s for %s", rcode, up.name, host)
			continue
		}
		ips, ttl, errParse := decodeDNSResponse(respA)
		if errParse != nil {
			upCancel()
			lastErr = errParse
			continue
		}
		ips = filterNonUnspecifiedIPs(ips)

		var ech []byte
		if fetchHTTPS {
			if respHTTPS, errH := r.doDoHPost(upCtx, up.url, qHTTPS); errH == nil {
				hintIPs, echCfg, _ := decodeHTTPSResponse(respHTTPS)
				ech = echCfg
				if len(ips) == 0 {
					ips = filterNonUnspecifiedIPs(hintIPs)
				}
			}
		}
		upCancel()

		if len(ips) == 0 {
			lastErr = fmt.Errorf("empty A record from %s for %s", up.name, host)
			continue
		}
		if ttl < 60 {
			ttl = 60
		}
		if ttl > 600 {
			ttl = 600
		}
		res := &ResolveResult{
			IPs:        ips,
			ECHConfigs: ech,
			ExpiresAt:  time.Now().Add(time.Duration(ttl) * time.Second),
			Source:     "doh:" + up.name,
		}
		if (metaHost && allBlackholedMetaIPs(ips)) || (twitchCDNHost && allThrottledTwitchCloudFrontIPs(ips)) {
			if fallbackRes == nil {
				fallbackRes = res
			}
			continue
		}
		if twitchCDNHost {
			r.rememberTwitchCleanIPs(host, ips)
		}
		return res, nil
	}
	if twitchCDNHost {
		if clean := r.getTwitchCleanIPs(host); len(clean) > 0 {
			return &ResolveResult{
				IPs:       clean,
				ExpiresAt: time.Now().Add(twitchCleanReplyTTL * time.Second),
				Source:    "doh:twitch-clean-cache",
			}, nil
		}
	}
	if fallbackRes != nil {
		return fallbackRes, nil
	}
	return nil, lastErr
}

func (r *Resolver) filterCircuitBreakerUpstreams(in []dohUpstream) []dohUpstream {
	now := time.Now()
	healthy := make([]dohUpstream, 0, len(in))
	r.mu.RLock()
	for _, u := range in {
		if exp, ok := r.cbUntil[u.url]; !ok || !now.Before(exp) {
			healthy = append(healthy, u)
		}
	}
	r.mu.RUnlock()
	if len(healthy) == 0 {
		return in
	}
	return healthy
}

func (r *Resolver) recordUpstreamResult(endpoint string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cbFails == nil {
		r.cbFails = make(map[string]int)
	}
	if r.cbUntil == nil {
		r.cbUntil = make(map[string]time.Time)
	}
	if ok {
		delete(r.cbFails, endpoint)
		delete(r.cbUntil, endpoint)
		return
	}
	r.cbFails[endpoint]++
	if r.cbFails[endpoint] >= 3 {
		r.cbUntil[endpoint] = time.Now().Add(30 * time.Second)
	}
}

func (r *Resolver) doDoHPost(ctx context.Context, endpoint string, wireQuery []byte) ([]byte, error) {
	if r == nil || r.client == nil {
		return nil, errors.New("nil doh resolver")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("doh http status %d", resp.StatusCode)
	}
	if ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))); ct != "" && !strings.Contains(ct, "application/dns-message") {
		return nil, fmt.Errorf("unexpected doh content-type %q", ct)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16384))
}

func encodeDNSQuery(host string, qtype uint16) ([]byte, error) {
	var buf bytes.Buffer
	// Header: ID=0 (RFC 8484 recommends 0 for cacheability), Flags=0x0100 (RD=1), QDCOUNT=1
	header := [12]byte{0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	buf.Write(header[:])

	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid dns label %q", label)
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)

	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], classIN)
	buf.Write(tail[:])
	return buf.Bytes(), nil
}

func skipDNSName(msg []byte, offset int) (int, error) {
	total := 0
	for {
		if offset >= len(msg) {
			return 0, errors.New("truncated dns name")
		}
		l := int(msg[offset])
		if l == 0 {
			return offset + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if offset+2 > len(msg) {
				return 0, errors.New("truncated dns pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if ptr >= len(msg) || ptr >= offset {
				return 0, errors.New("invalid dns pointer")
			}
			return offset + 2, nil
		}
		// Reject reserved RFC 1035/6891 label bits (0x40 / 0x80).
		if l&0xC0 != 0 {
			return 0, errors.New("invalid dns label type")
		}
		total += 1 + l
		if total > 255 || offset+1+l > len(msg) {
			return 0, errors.New("invalid dns name length")
		}
		offset += 1 + l
	}
}

func skipUncompressedDNSName(msg []byte, offset int) (int, error) {
	total := 0
	for {
		if offset >= len(msg) {
			return 0, errors.New("truncated dns name")
		}
		l := int(msg[offset])
		if l == 0 {
			return offset + 1, nil
		}
		if l&0xC0 != 0 {
			return 0, errors.New("compressed or reserved label forbidden")
		}
		total += 1 + l
		if total > 255 || offset+1+l > len(msg) {
			return 0, errors.New("invalid dns name length")
		}
		offset += 1 + l
	}
}

func decodeDNSResponse(msg []byte) ([]net.IP, uint32, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("truncated dns header")
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	pos := 12
	var err error
	for i := 0; i < qdCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil {
			return nil, 0, err
		}
		if pos+4 > len(msg) {
			return nil, 0, errors.New("truncated dns question")
		}
		pos += 4
	}

	var ips []net.IP
	var minTTL uint32 = 300
	for i := 0; i < anCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil {
			return nil, 0, err
		}
		if pos+10 > len(msg) {
			return nil, 0, errors.New("truncated dns rr")
		}
		rrType := binary.BigEndian.Uint16(msg[pos : pos+2])
		ttl := binary.BigEndian.Uint32(msg[pos+4 : pos+8])
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10
		if pos+rdLen > len(msg) {
			return nil, 0, errors.New("truncated dns rdata")
		}
		if rrType == TypeA && rdLen == 4 {
			ip := make(net.IP, 4)
			copy(ip, msg[pos:pos+4])
			ips = append(ips, ip)
			if ttl < minTTL {
				minTTL = ttl
			}
		}
		pos += rdLen
	}
	return ips, minTTL, nil
}

// decodeHTTPSResponse parses RFC 9460 HTTPS (Type 65) records for ECHConfigList and ipv4hint.
func decodeHTTPSResponse(msg []byte) ([]net.IP, []byte, error) {
	if len(msg) < 12 {
		return nil, nil, errors.New("truncated dns header")
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	pos := 12
	var err error
	for i := 0; i < qdCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil {
			return nil, nil, err
		}
		if pos+4 > len(msg) {
			return nil, nil, errors.New("truncated dns question")
		}
		pos += 4
	}

	var hintIPs []net.IP
	var echConfig []byte
	for i := 0; i < anCount; i++ {
		pos, err = skipDNSName(msg, pos)
		if err != nil {
			return nil, nil, err
		}
		if pos+10 > len(msg) {
			return nil, nil, errors.New("truncated dns rr")
		}
		rrType := binary.BigEndian.Uint16(msg[pos : pos+2])
		rdLen := int(binary.BigEndian.Uint16(msg[pos+8 : pos+10]))
		pos += 10
		if pos+rdLen > len(msg) {
			return nil, nil, errors.New("truncated dns rdata")
		}
		rdata := msg[pos : pos+rdLen]
		pos += rdLen

		if rrType != TypeHTTPS || len(rdata) < 3 {
			continue
		}
		// SvcPriority (2 bytes), skip TargetName (wire-encoded strictly without compression per RFC 9460 §2.2)
		rpos := 2
		rpos, err = skipUncompressedDNSName(rdata, rpos)
		if err != nil {
			continue
		}
		// SvcParams: key(2) + len(2) + value(len)
		for rpos+4 <= len(rdata) {
			key := binary.BigEndian.Uint16(rdata[rpos : rpos+2])
			valLen := int(binary.BigEndian.Uint16(rdata[rpos+2 : rpos+4]))
			rpos += 4
			if rpos+valLen > len(rdata) {
				break
			}
			val := rdata[rpos : rpos+valLen]
			rpos += valLen

			switch key {
			case svcbKeyECH:
				if len(echConfig) == 0 && len(val) > 0 {
					echConfig = append([]byte(nil), val...)
				}
			case svcbKeyIPv4Hint:
				for j := 0; j+4 <= len(val); j += 4 {
					ip := make(net.IP, 4)
					copy(ip, val[j:j+4])
					hintIPs = append(hintIPs, ip)
				}
			}
		}
	}
	return hintIPs, echConfig, nil
}
