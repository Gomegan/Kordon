package desktop

import "testing"

func TestIsAllowedLoopbackUIURL(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:10809",
		"http://localhost:10809/",
		"http://[::1]:10809",
		"http://127.0.0.2:8080/status",
		"  http://LOCALHOST:10809  ",
	}
	for _, raw := range allowed {
		if !IsAllowedLoopbackUIURL(raw) {
			t.Errorf("expected IsAllowedLoopbackUIURL(%q) == true", raw)
		}
	}

	rejected := []string{
		"",
		"https://127.0.0.1:10809",
		"https://evil.com",
		"http://example.com",
		"http://192.168.1.1:10809",
		"http://0.0.0.0:10809",
		"file:///C:/Windows/win.ini",
		"javascript:alert(1)",
		"http://user:pass@127.0.0.1:10809",
		"http://localhost.evil.com:10809",
	}
	for _, raw := range rejected {
		if IsAllowedLoopbackUIURL(raw) {
			t.Errorf("expected IsAllowedLoopbackUIURL(%q) == false", raw)
		}
	}
}

func TestIsSameLoopbackOrigin(t *testing.T) {
	base := "http://127.0.0.1:10809"
	if !IsSameLoopbackOrigin("http://127.0.0.1:10809/", base) {
		t.Fatalf("expected root path on same origin allowed")
	}
	if !IsSameLoopbackOrigin("http://127.0.0.1:10809/api/status?x=1", base) {
		t.Fatalf("expected subpath on same origin allowed")
	}
	for _, bad := range []string{
		"http://127.0.0.1:10810/",
		"http://localhost:10809/",
		"https://127.0.0.1:10809/",
		"https://evil.example.com/",
		"http://user:pass@127.0.0.1:10809/",
		"javascript:alert(1)",
	} {
		if IsSameLoopbackOrigin(bad, base) {
			t.Errorf("expected IsSameLoopbackOrigin(%q, %q) == false", bad, base)
		}
	}
}

func TestBuildBootstrapNavigateURL(t *testing.T) {
	base := "http://127.0.0.1:10809"
	got := buildBootstrapNavigateURL(base, "abc123")
	want := "http://127.0.0.1:10809/?kordon_token=abc123"
	if got != want {
		t.Fatalf("buildBootstrapNavigateURL() = %q, want %q", got, want)
	}
	if !IsSameLoopbackOrigin(got, base) {
		t.Fatalf("expected bootstrap URL %q to satisfy IsSameLoopbackOrigin against %q", got, base)
	}
}
