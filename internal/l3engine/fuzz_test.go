package l3engine

import (
	"strings"
	"testing"
)

func FuzzIsValidDomain(f *testing.F) {
	f.Add("example.com")
	f.Add("sub.discord.com.")
	f.Add("-bad.com")
	f.Add("bad domain.com")
	f.Add("example.com;rm -rf /")
	f.Add("steam.exe")
	f.Add(`C:\Program Files\Game\game.exe`)
	f.Add("--dpi-desync=fake")
	f.Add("")

	f.Fuzz(func(t *testing.T, raw string) {
		if IsValidDomain(raw) {
			norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
			if strings.HasPrefix(norm, "-") || strings.ContainsAny(norm, " \t\r\n,;:/\\@<>|?*\"'=") {
				t.Fatalf("IsValidDomain accepted unsafe input %q", raw)
			}
		}
		apps := NormalizeExcludeApps([]string{raw})
		for _, a := range apps {
			if a == "" || strings.HasPrefix(a, "-") || strings.ContainsAny(a, " \t\r\n,;:<>|?*@=\"'/\\") {
				t.Fatalf("NormalizeExcludeApps returned unsafe app %q from %q", a, raw)
			}
		}
	})
}
