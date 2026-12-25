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
