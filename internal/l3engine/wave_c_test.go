package l3engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWaveCL3EngineLuaAndLists(t *testing.T) {
	// 1. easyanticheat.net must NOT be in GamesSignalingTCP
	p := DefaultProfile()
	p.GamesStrategy = "fake_tcpseg_md5"
	joined := strings.Join(BuildWinwsArgs(t.TempDir(), p), " ")
	if strings.Contains(joined, "easyanticheat.net") {
		t.Errorf("GamesSignalingTCP must not include easyanticheat.net")
	}

	// 2. ISPProfileStore caps stored entries at 64
	storePath := filepath.Join(t.TempDir(), "isp.json")
	st := NewISPProfileStore(storePath)
	for i := 0; i < 80; i++ {
		sig := NetworkSignature{Key: fmt.Sprintf("Ethernet|10.%d.0.0/24", i), InterfaceName: "Ethernet"}
		if err := st.Save(sig, p); err != nil {
			t.Fatalf("Save(%d): %v", i, err)
		}
	}
	if got := st.Count(); got != maxISPStoreEntries {
		t.Errorf("expected ISPProfileStore capped at %d, got %d", maxISPStoreEntries, got)
	}

	// 3. Router export POSIX quote helper + SpotifyCoversCDN
	if q := posixShellSingleQuote("a'b"); q != `'a'\''b'` {
		t.Errorf("unexpected posixShellSingleQuote: %s", q)
	}
	exp := BuildRouterExport(DefaultProfile())
	if !strings.Contains(exp.Config, "i.scdn.co") {
		t.Errorf("expected BuildRouterExport to include SpotifyCoversCDN (i.scdn.co)")
	}

	// 4. list-general.txt typo fixed (no discord.status, has discordstatus.com)
	lgBytes, err := os.ReadFile(filepath.Join("..", "..", "engine", "lists", "list-general.txt"))
	if err != nil {
		t.Fatalf("read list-general.txt: %v", err)
	}
	lg := string(lgBytes)
	if strings.Contains(lg, "\ndiscord.status\n") || strings.Contains(lg, "\ndiscord.status\r\n") {
		t.Errorf("list-general.txt still contains discord.status typo")
	}
	if !strings.Contains(lg, "discordstatus.com") {
		t.Errorf("list-general.txt missing discordstatus.com")
	}

	// 5. kordon-brain.lua static safety checks
	luaBytes, err := os.ReadFile(filepath.Join("..", "..", "engine", "lua", "kordon-brain.lua"))
	if err != nil {
		t.Fatalf("read kordon-brain.lua: %v", err)
	}
	luaSrc := string(luaBytes)
	for _, must := range []string{"host_matches_suffix", "stride <= 0", `type(ttl) == "number"`, "is_raw_ip"} {
		if !strings.Contains(luaSrc, must) {
			t.Errorf("kordon-brain.lua missing expected hardening %q", must)
		}
	}
	if strings.Contains(luaSrc, `h:find("youtube.com"`) {
		t.Errorf("kordon-brain.lua still uses substring match on youtube.com")
	}
}
