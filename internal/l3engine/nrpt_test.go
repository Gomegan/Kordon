package l3engine

import (
	"context"
	"net"
	"testing"

	"kordon/internal/dns"
)

func TestNRPTMatchingHelpers(t *testing.T) {
	if !matchNRPTNamespace("gemini.google.com", "gemini.google.com") {
		t.Fatalf("expected exact NRPT match")
	}
	if !matchNRPTNamespace("sub.google.com.", ".google.com") {
		t.Fatalf("expected suffix NRPT match")
	}
	if !matchNRPTNamespace("google.com", ".google.com") {
		t.Fatalf("expected suffix NRPT root match")
	}
	if matchNRPTNamespace("evilgemini.google.com", "gemini.google.com") {
		t.Fatalf("unexpected match for non-exact namespace")
	}
	if matchNRPTNamespace("gemini.google.com", ".") {
		t.Fatalf("root dot namespace must not match")
	}

	cases := []struct {
		servers string
		want    bool
	}{
		{"127.0.0.53", true},
		{"127.0.0.1", false},
		{"127.0.0.1;::1", false},
		{"127.0.0.1;127.0.0.53", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := parseNRPTServersIsExternal(tc.servers); got != tc.want {
			t.Errorf("parseNRPTServersIsExternal(%q) = %v, want %v", tc.servers, got, tc.want)
		}
	}

	if got := formatNRPTConflict(&NRPTMatch{Servers: "127.0.0.53", Comment: "AG_UNLOCKER_NRPT_V2"}); got != "AG_UNLOCKER_NRPT_V2 -> 127.0.0.53" {
		t.Fatalf("unexpected formatNRPTConflict with comment: %q", got)
	}
	if got := formatNRPTConflict(&NRPTMatch{Servers: "127.0.0.53"}); got != "127.0.0.53" {
		t.Fatalf("unexpected formatNRPTConflict without comment: %q", got)
	}
}

func TestDiagnoseSiteDetectsNRPTConflict(t *testing.T) {
	origNRPT := detectNRPTConflictFn
	origResolve := resolveSiteDiagFn
	t.Cleanup(func() {
		detectNRPTConflictFn = origNRPT
		resolveSiteDiagFn = origResolve
	})

	detectNRPTConflictFn = func(host string) *NRPTMatch {
		if host == "gemini.google.com" {
			return &NRPTMatch{
				Namespace: "gemini.google.com",
				Servers:   "127.0.0.53",
				Comment:   "AG_UNLOCKER_NRPT_V2",
			}
		}
		return nil
	}
	resolveSiteDiagFn = func(ctx context.Context, resolver *dns.Resolver, host string, useSystemOnly bool) (*dns.ResolveResult, error) {
		if useSystemOnly {
			return nil, context.DeadlineExceeded
		}
		return &dns.ResolveResult{
			IPs:    []net.IP{net.IPv4(109, 120, 187, 249)},
			Source: "doh:magicdns",
		}, nil
	}

	diag := DiagnoseSite(context.Background(), nil, Profile{}, "https://gemini.google.com/app")
	if diag.Verdict != "DNS_NRPT_CONFLICT" {
		t.Fatalf("expected verdict DNS_NRPT_CONFLICT, got %q (%+v)", diag.Verdict, diag)
	}
	if diag.NRPTConflict != "AG_UNLOCKER_NRPT_V2 -> 127.0.0.53" {
		t.Fatalf("unexpected NRPTConflict: %q", diag.NRPTConflict)
	}
}
