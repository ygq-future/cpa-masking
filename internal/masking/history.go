package masking

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// HistoryEntry stores one deduplicated masking record with original, placeholder, and occurrence count.
type HistoryEntry struct {
	Original    string    `json:"original"`
	Placeholder string    `json:"placeholder,omitempty"`
	Label       string    `json:"label"`
	Source      string    `json:"source,omitempty"`
	Action      string    `json:"action"`
	Count       int64     `json:"count"`
	Model       string    `json:"model,omitempty"`
	Format      string    `json:"format,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// HistoryRecordInput describes one detected or masked item to upsert into HistoryStore.
type HistoryRecordInput struct {
	Original    string
	Placeholder string
	Label       string
	Source      string
	Action      string
	Model       string
	Format      string
}

type historyDocument struct {
	SchemaVersion int            `json:"schema_version"`
	Entries       []HistoryEntry `json:"entries"`
}

// HistoryStore maintains deduplicated masking history in memory and persists it in compact JSON
// capped at maxBytes (default 1 MiB).
type HistoryStore struct {
	mu       sync.RWMutex
	path     string
	maxBytes int
	entries  []*HistoryEntry
	index    map[string]*HistoryEntry
}

// NewHistoryStore loads persisted history from path (if non-empty) and initializes a bounded store.
func NewHistoryStore(path string, maxBytes int) (*HistoryStore, error) {
	if maxBytes <= 0 {
		maxBytes = MaxHistoryFileBytes
	}
	store := &HistoryStore{
		path:     strings.TrimSpace(path),
		maxBytes: maxBytes,
		entries:  make([]*HistoryEntry, 0),
		index:    make(map[string]*HistoryEntry),
	}
	if store.path == "" {
		return store, nil
	}

	data, err := os.ReadFile(store.path)
	if errors.Is(err, fs.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return store, fmt.Errorf("read %s: %w", store.path, err)
	}

	var doc historyDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return store, fmt.Errorf("decode %s: %w", store.path, err)
	}

	for _, raw := range doc.Entries {
		if raw.Original == "" {
			continue
		}
		entry := raw
		if entry.Count <= 0 {
			entry.Count = 1
		}
		if entry.Action == "" {
			entry.Action = string(ActionMask)
		}
		key := historyKey(entry.Original, entry.Placeholder, entry.Action)
		if existing, dup := store.index[key]; dup {
			existing.Count += entry.Count
			if entry.FirstSeen.Before(existing.FirstSeen) && !entry.FirstSeen.IsZero() {
				existing.FirstSeen = entry.FirstSeen
			}
			if entry.LastSeen.After(existing.LastSeen) {
				existing.LastSeen = entry.LastSeen
				if entry.Model != "" {
					existing.Model = entry.Model
				}
				if entry.Format != "" {
					existing.Format = entry.Format
				}
			}
			continue
		}
		cp := entry
		store.index[key] = &cp
		store.entries = append(store.entries, &cp)
	}

	store.mu.Lock()
	trimmed, encoded, err := store.trimToMaxBytesLocked()
	store.mu.Unlock()
	if err != nil {
		return store, err
	}
	if trimmed {
		if saveErr := writeAtomic(store.path, encoded); saveErr != nil {
			return store, saveErr
		}
	}
	return store, nil
}

// Record deduplicates inputs by (original, placeholder) (or (original, action) when unmasked),
// increments counts, trims oldest entries if compact JSON exceeds maxBytes, and saves atomically.
func (h *HistoryStore) Record(inputs []HistoryRecordInput) error {
	if h == nil || len(inputs) == 0 {
		return nil
	}
	now := time.Now().UTC()

	h.mu.Lock()
	defer h.mu.Unlock()

	changed := false
	for _, in := range inputs {
		if in.Original == "" {
			continue
		}
		action := strings.TrimSpace(in.Action)
		if action == "" {
			action = string(ActionMask)
		}
		key := historyKey(in.Original, in.Placeholder, action)
		if existing, ok := h.index[key]; ok {
			existing.Count++
			existing.LastSeen = now
			if in.Label != "" {
				existing.Label = in.Label
			}
			if in.Source != "" {
				existing.Source = in.Source
			}
			existing.Action = action
			if in.Model != "" {
				existing.Model = in.Model
			}
			if in.Format != "" {
				existing.Format = in.Format
			}
			changed = true
			continue
		}

		entry := &HistoryEntry{
			Original:    in.Original,
			Placeholder: in.Placeholder,
			Label:       in.Label,
			Source:      in.Source,
			Action:      action,
			Count:       1,
			Model:       in.Model,
			Format:      in.Format,
			FirstSeen:   now,
			LastSeen:    now,
		}
		h.index[key] = entry
		h.entries = append(h.entries, entry)
		changed = true
	}

	if !changed {
		return nil
	}

	_, encoded, err := h.trimToMaxBytesLocked()
	if err != nil {
		return err
	}
	if h.path == "" {
		return nil
	}
	return writeAtomic(h.path, encoded)
}

// Entries returns deduplicated history entries sorted newest-first, optionally filtered by substring query.
func (h *HistoryStore) Entries(limit int, query string) ([]HistoryEntry, int) {
	if h == nil {
		return []HistoryEntry{}, 0
	}
	needle := strings.ToLower(strings.TrimSpace(query))

	h.mu.RLock()
	defer h.mu.RUnlock()

	total := len(h.entries)
	out := make([]HistoryEntry, 0, min(total, max(limit, total)))
	for _, entry := range h.entries {
		if needle != "" && !matchesHistoryQuery(entry, needle) {
			continue
		}
		out = append(out, *entry)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, total
}

// AllMappings returns all persisted placeholder-to-original pairs for hydrating the runtime Vault.
func (h *HistoryStore) AllMappings() []VaultMapping {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]VaultMapping, 0, len(h.entries))
	for _, entry := range h.entries {
		if entry.Placeholder == "" || entry.Original == "" {
			continue
		}
		out = append(out, VaultMapping{
			Placeholder: entry.Placeholder,
			Label:       entry.Label,
			Original:    entry.Original,
		})
	}
	return out
}

// Clear removes all history entries and persists an empty compact JSON file.
func (h *HistoryStore) Clear() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	h.entries = h.entries[:0]
	clear(h.index)
	if h.path == "" {
		return nil
	}
	data, err := json.Marshal(historyDocument{
		SchemaVersion: storageSchemaVersion,
		Entries:       []HistoryEntry{},
	})
	if err != nil {
		return err
	}
	return writeAtomic(h.path, data)
}

func (h *HistoryStore) trimToMaxBytesLocked() (bool, []byte, error) {
	sort.SliceStable(h.entries, func(i, j int) bool {
		if !h.entries[i].LastSeen.Equal(h.entries[j].LastSeen) {
			return h.entries[i].LastSeen.After(h.entries[j].LastSeen)
		}
		if h.entries[i].Count != h.entries[j].Count {
			return h.entries[i].Count > h.entries[j].Count
		}
		return h.entries[i].Original < h.entries[j].Original
	})

	marshalCount := func(n int) ([]byte, error) {
		slice := make([]HistoryEntry, n)
		for i := range n {
			slice[i] = *h.entries[i]
		}
		return json.Marshal(historyDocument{
			SchemaVersion: storageSchemaVersion,
			Entries:       slice,
		})
	}

	if len(h.entries) == 0 {
		data, err := marshalCount(0)
		return false, data, err
	}

	data, err := marshalCount(len(h.entries))
	if err != nil {
		return false, nil, err
	}
	if len(data) <= h.maxBytes {
		return false, data, nil
	}

	// Drop any single entry that alone exceeds the budget so it cannot wipe normal history.
	perEntryCap := max(h.maxBytes-64, 0)
	filtered := make([]*HistoryEntry, 0, len(h.entries))
	trimmed := false
	for _, entry := range h.entries {
		single, singleErr := json.Marshal(entry)
		if singleErr != nil || len(single) > perEntryCap {
			trimmed = true
			continue
		}
		filtered = append(filtered, entry)
	}
	h.entries = filtered
	if len(h.entries) == 0 {
		clear(h.index)
		emptyData, emptyErr := marshalCount(0)
		return true, emptyData, emptyErr
	}

	data, err = marshalCount(len(h.entries))
	if err != nil {
		return false, nil, err
	}
	if len(data) <= h.maxBytes {
		h.rebuildIndexLocked()
		return trimmed, data, nil
	}

	lo, hi := 0, len(h.entries)
	best := 0
	var bestData []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		cand, candErr := marshalCount(mid)
		if candErr != nil {
			return false, nil, candErr
		}
		if len(cand) <= h.maxBytes {
			best = mid
			bestData = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	if bestData == nil {
		var emptyErr error
		bestData, emptyErr = marshalCount(0)
		if emptyErr != nil {
			return false, nil, emptyErr
		}
		best = 0
	}

	if best < len(h.entries) {
		trimmed = true
		h.entries = h.entries[:best]
	}
	h.rebuildIndexLocked()
	return trimmed, bestData, nil
}

func (h *HistoryStore) rebuildIndexLocked() {
	clear(h.index)
	for _, entry := range h.entries {
		key := historyKey(entry.Original, entry.Placeholder, entry.Action)
		h.index[key] = entry
	}
}

func historyKey(original, placeholder, action string) string {
	if placeholder != "" {
		return original + "\x00" + placeholder
	}
	return original + "\x00\x00" + action
}

func matchesHistoryQuery(entry *HistoryEntry, needle string) bool {
	return strings.Contains(strings.ToLower(entry.Original), needle) ||
		strings.Contains(strings.ToLower(entry.Placeholder), needle) ||
		strings.Contains(strings.ToLower(entry.Label), needle) ||
		strings.Contains(strings.ToLower(entry.Source), needle) ||
		strings.Contains(strings.ToLower(entry.Model), needle)
}
