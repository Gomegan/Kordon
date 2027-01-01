package l3engine

import (
	"encoding/json"
	"sort"
	"sync"
	"time"

	"kordon/internal/winsys"
)

const (
	maxISPStoreEntries = 64
	maxISPStoreBytes   = 256 << 10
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
	if raw, err := winsys.ReadFileBoundedNoReparse(path, maxISPStoreBytes); err == nil {
		var loaded map[string]ISPProfileEntry
		if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
			s.data = loaded
		}
	}
	return s
}

func (s *ISPProfileStore) saveLocked() error {
	for len(s.data) > maxISPStoreEntries {
		type item struct {
			key string
			at  time.Time
		}
		items := make([]item, 0, len(s.data))
		for k, v := range s.data {
			items = append(items, item{key: k, at: v.UpdatedAt})
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].at.Before(items[j].at)
		})
		for _, it := range items {
			if len(s.data) <= maxISPStoreEntries {
				break
			}
			delete(s.data, it.key)
		}
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	return winsys.AtomicWriteDurable(s.path, raw, 0o600)
}

// Lookup returns the cached profile entry for networkKey if present.
func (s *ISPProfileStore) Lookup(networkKey string) (ISPProfileEntry, bool) {
	if s == nil || networkKey == "" {
		return ISPProfileEntry{}, false
	}
	s.mu.RLock()
	ent, ok := s.data[networkKey]
	if ok {
		ent.FallbackStrategies = cloneFallbackMap(ent.FallbackStrategies)
	}
	s.mu.RUnlock()
	if !ok {
		return ISPProfileEntry{}, false
	}
	if ent.DiscordStrategy == "fake_badsum_disorder" {
		if nextDC, nextFB, changed := promoteCleanDiscordFallback(ent.DiscordStrategy, ent.FallbackStrategies[ClassDiscord]); changed {
			ent.DiscordStrategy = nextDC
			if ent.FallbackStrategies == nil {
				ent.FallbackStrategies = make(map[ServiceClass][]string)
			}
			ent.FallbackStrategies[ClassDiscord] = nextFB
			s.mu.Lock()
			if cur, exists := s.data[networkKey]; exists && cur.DiscordStrategy == "fake_badsum_disorder" {
				cur.DiscordStrategy = nextDC
				cur.FallbackStrategies = cloneFallbackMap(ent.FallbackStrategies)
				s.data[networkKey] = cur
				_ = s.saveLocked()
			}
			s.mu.Unlock()
		}
	}
	if ent.GeneralStrategy == "fake_autottl_disorder" || ent.GeneralStrategy == "fake_clone_autottl" {
		oldGen := ent.GeneralStrategy
		if nextGen, nextFB, changed := promoteHopIndependentGeneralFallback(oldGen, ent.FallbackStrategies[ClassGeneral]); changed {
			ent.GeneralStrategy = nextGen
			if ent.FallbackStrategies == nil {
				ent.FallbackStrategies = make(map[ServiceClass][]string)
			}
			ent.FallbackStrategies[ClassGeneral] = nextFB
			s.mu.Lock()
			if cur, exists := s.data[networkKey]; exists && cur.GeneralStrategy == oldGen {
				cur.GeneralStrategy = nextGen
				cur.FallbackStrategies = cloneFallbackMap(ent.FallbackStrategies)
				s.data[networkKey] = cur
				_ = s.saveLocked()
			}
			s.mu.Unlock()
		}
	}
	return ent, true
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
	return s.saveLocked()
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
