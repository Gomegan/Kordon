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
	NetworkKey      string    `json:"network_key"`
	InterfaceName   string    `json:"interface_name"`
	YouTubeStrategy string    `json:"youtube_strategy"`
	DiscordStrategy string    `json:"discord_strategy"`
	GamesStrategy   string    `json:"games_strategy"`
	GeneralStrategy string    `json:"general_strategy"`
	UpdatedAt       time.Time `json:"updated_at"`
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
	return ent, ok
}

// Save records the winning strategy tuple for networkKey and persists atomically to disk.
func (s *ISPProfileStore) Save(sig NetworkSignature, p Profile) error {
	if s == nil || sig.Key == "" {
		return nil
	}
	s.mu.Lock()
	s.data[sig.Key] = ISPProfileEntry{
		NetworkKey:      sig.Key,
		InterfaceName:   sig.InterfaceName,
		YouTubeStrategy: p.YouTubeStrategy,
		DiscordStrategy: p.DiscordStrategy,
		GamesStrategy:   p.GamesStrategy,
		GeneralStrategy: p.GeneralStrategy,
		UpdatedAt:       time.Now(),
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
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
