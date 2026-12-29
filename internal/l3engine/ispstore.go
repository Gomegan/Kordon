package l3engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ISPProfileEntry stores a winning synthesized strategy subset for a specific network/ISP signature.
type ISPProfileEntry struct {
	NetworkKey         string                    `json:"network_key"`
	InterfaceName      string                    `json:"interface_name"`
	YouTubeStrategy    string                    `json:"youtube_strategy"`
	DiscordStrategy    string                    `json:"discord_strategy"`
	CloudflareStrategy string                    `json:"cloudflare_strategy,omitempty"`
	GamesStrategy      string                    `json:"games_strategy"`
	GeneralStrategy    string                    `json:"general_strategy"`
	FallbackStrategies map[ServiceClass][]string `json:"fallback_strategies,omitempty"`
	UpdatedAt          time.Time                 `json:"updated_at"`
}

func cloneFallbackMap(src map[ServiceClass][]string) map[ServiceClass][]string {
	if src == nil {
		return nil
	}
	dst := make(map[ServiceClass][]string, len(src))
	for k, v := range src {
		if v != nil {
			cp := make([]string, len(v))
			copy(cp, v)
			dst[k] = cp
		}
	}
	return dst
}

// ISPProfileStore persists per-network/ISP synthesized profiles in kordon-isp-profiles.json
// so switching between Home Ethernet, Mobile Hotspot, and Work Wi-Fi applies the winning
// strategies for that ISP in <0.5 seconds without re-running a 60s benchmark!
type ISPProfileStore struct {
	path string
	mu   sync.RWMutex
	data map[string]ISPProfileEntry
}

// NewISPProfileStore loads (or initializes) a per-ISP profile cache at path.
func NewISPProfileStore(path string) *ISPProfileStore {
	s := &ISPProfileStore{
		path: path,
		data: make(map[string]ISPProfileEntry),
	}
	if raw, err := os.ReadFile(path); err == nil {
		var loaded map[string]ISPProfileEntry
		if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
			s.data = loaded
		}
	}
	return s
}

// Lookup returns the cached profile entry for networkKey if present.
func (s *ISPProfileStore) Lookup(networkKey string) (ISPProfileEntry, bool) {
	if s == nil || networkKey == "" {
		return ISPProfileEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ent, ok := s.data[networkKey]
	if ok {
		ent.FallbackStrategies = cloneFallbackMap(ent.FallbackStrategies)
		if ent.DiscordStrategy == "fake_badsum_disorder" {
			if nextDC, nextFB, changed := promoteCleanDiscordFallback(ent.DiscordStrategy, ent.FallbackStrategies[ClassDiscord]); changed {
				ent.DiscordStrategy = nextDC
				if ent.FallbackStrategies == nil {
					ent.FallbackStrategies = make(map[ServiceClass][]string)
				}
				ent.FallbackStrategies[ClassDiscord] = nextFB
			}
		}
	}
	return ent, ok
}

// Save records the winning strategy tuple for networkKey and persists atomically to disk.
func (s *ISPProfileStore) Save(sig NetworkSignature, p Profile) error {
	if s == nil || sig.Key == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[sig.Key] = ISPProfileEntry{
		NetworkKey:         sig.Key,
		InterfaceName:      sig.InterfaceName,
		YouTubeStrategy:    p.YouTubeStrategy,
		DiscordStrategy:    p.DiscordStrategy,
		CloudflareStrategy: p.CloudflareStrategy,
		GamesStrategy:      p.GamesStrategy,
		GeneralStrategy:    p.GeneralStrategy,
		FallbackStrategies: cloneFallbackMap(p.FallbackStrategies),
		UpdatedAt:          time.Now(),
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmpFile, err := os.CreateTemp(dir, "kordon-isp-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Count returns how many distinct networks/ISPs are cached.
func (s *ISPProfileStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data)
}
