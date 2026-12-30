package tgproxy

import (
	"context"
	"testing"
)

func TestWaveCTGProxyValidation(t *testing.T) {
	for _, bad := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "localhost", "evil.local"} {
		if _, err := resolvePublicProxyIP(context.Background(), bad); err == nil {
			t.Errorf("resolvePublicProxyIP(%q) expected error", bad)
		}
	}
	for _, badSNI := range []string{"127.0.0.1", "localhost", "bad.local", "evil\r\nheader.com"} {
		if isValidSNIDomain(badSNI) {
			t.Errorf("isValidSNIDomain(%q) = true, want false", badSNI)
		}
	}
	if !isValidSNIDomain("www.google.com") {
		t.Errorf("expected www.google.com to pass isValidSNIDomain")
	}
}
