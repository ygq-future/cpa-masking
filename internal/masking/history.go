package masking

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
)

const requestHistorySchemaVersion = 2

type legacyHistoryEntry struct {
	Original    string `json:"original"`
	Placeholder string `json:"placeholder,omitempty"`
	Label       string `json:"label"`
}

type requestHistoryDocument struct {
	SchemaVersion int             `json:"schema_version"`
	Requests      []RequestRecord `json:"requests"`
}

// RequestStore persists recent masked request records in history.json.
// Records are ordered newest-first and capped by maxRequestRecords and maxBytes.
type RequestStore struct {
	mu             sync.RWMutex
	path           string
	maxBytes       int
	records        []RequestRecord
	legacyMappings []VaultMapping
}

// NewRequestStore loads persisted request records from path and upgrades the
// retired deduplicated history format in place.
func NewRequestStore(path string, maxBytes int) (*RequestStore, error) {
	if maxBytes <= 0 {
		maxBytes = MaxHistoryFileBytes
	}
	store := &RequestStore{
		path:     strings.TrimSpace(path),
		maxBytes: maxBytes,
		records:  make([]RequestRecord, 0),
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

	var doc struct {
		SchemaVersion int                  `json:"schema_version"`
		Requests      []RequestRecord      `json:"requests"`
		Entries       []legacyHistoryEntry `json:"entries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return store, fmt.Errorf("decode %s: %w", store.path, err)
	}

	if doc.Requests != nil {
		for _, rec := range doc.Requests {
			rec = normalizeRequestRecord(rec)
			if len(rec.Items) == 0 {
				continue
			}
			store.records = append(store.records, rec)
		}
	} else {
		// Old deduplicated history is only used to hydrate the in-memory Vault
		// for the current session; the file is rewritten with request records.
		for _, entry := range doc.Entries {
			if entry.Original == "" || entry.Placeholder == "" {
				continue
			}
			store.legacyMappings = append(store.legacyMappings, VaultMapping{
				Placeholder: entry.Placeholder,
				Label:       entry.Label,
				Original:    entry.Original,
			})
		}
		if err := store.saveLocked(); err != nil {
			return store, err
		}
		return store, nil
	}

	fits := store.recordsFitLocked()
	if !fits {
		if err := store.saveLocked(); err != nil {
			return store, err
		}
	}
	return store, nil
}

// Add inserts or replaces one completed request record and persists history.json.
func (r *RequestStore) Add(record RequestRecord) error {
	if r == nil {
		return nil
	}
	record = normalizeRequestRecord(record)
	if len(record.Items) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if record.RequestID != "" {
		for i := range r.records {
			if r.records[i].RequestID == record.RequestID {
				r.records = append(r.records[:i], r.records[i+1:]...)
				break
			}
		}
	}
	r.records = append([]RequestRecord{record}, r.records...)
	return r.saveLocked()
}

// UpdateUsage accumulates CPA token counters onto the persisted request record
// matching by execution RequestID first and inbound TraceID second.
func (r *RequestStore) UpdateUsage(usage UsageRecord) (bool, error) {
	if r == nil || (usage.RequestID == "" && usage.TraceID == "") {
		return false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := -1
	if usage.RequestID != "" {
		for i := range r.records {
			if r.records[i].RequestID == usage.RequestID {
				idx = i
				break
			}
		}
	}
	if idx < 0 && usage.TraceID != "" {
		for i := range r.records {
			if r.records[i].TraceID == usage.TraceID {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		return false, nil
	}
	applyUsageTokens(&r.records[idx], usage)
	return true, r.saveLocked()
}

// Requests returns deep-copied request records newest-first, optionally filtered.
func (r *RequestStore) Requests(limit int, query string) ([]RequestRecord, int) {
	out, total := r.RequestsPage(limit, 0, query)
	return out, total
}

// RequestsPage returns deep-copied request records newest-first with offset
// pagination. total is the number of records matching query.
func (r *RequestStore) RequestsPage(limit, offset int, query string) ([]RequestRecord, int) {
	if r == nil {
		return []RequestRecord{}, 0
	}
	if offset < 0 {
		offset = 0
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := 0
	out := make([]RequestRecord, 0)
	for i := range r.records {
		rec := &r.records[i]
		if needle != "" && !matchesRequestQuery(rec, needle) {
			continue
		}
		if total >= offset && (limit <= 0 || len(out) < limit) {
			out = append(out, cloneRequestRecord(*rec))
		}
		total++
	}
	return out, total
}

// AllMappings returns placeholder-to-original mappings from stored request records
// (plus legacy entries loaded for this session) to hydrate the runtime Vault.
func (r *RequestStore) AllMappings() []VaultMapping {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]VaultMapping, 0)
	seen := make(map[string]struct{})
	add := func(m VaultMapping) {
		if m.Placeholder == "" || m.Original == "" {
			return
		}
		key := m.Placeholder + "\x00" + m.Original
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, m)
	}
	for _, m := range r.legacyMappings {
		add(m)
	}
	for i := range r.records {
		for _, item := range r.records[i].Items {
			if item.Placeholder == "" {
				continue
			}
			add(VaultMapping{Placeholder: item.Placeholder, Label: item.Label, Original: item.Original})
		}
	}
	return out
}

// Clear removes all persisted request records and rewrites history.json.
func (r *RequestStore) Clear() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = r.records[:0]
	r.legacyMappings = nil
	return r.saveLocked()
}

func (r *RequestStore) saveLocked() error {
	if len(r.records) > maxRequestRecords {
		r.records = r.records[:maxRequestRecords]
	}
	for {
		data, err := json.Marshal(requestHistoryDocument{
			SchemaVersion: requestHistorySchemaVersion,
			Requests:      r.records,
		})
		if err != nil {
			return err
		}
		if len(data) <= r.maxBytes || len(r.records) == 0 {
			if r.path == "" {
				return nil
			}
			return writeAtomic(r.path, data)
		}
		r.records = r.records[:len(r.records)-1]
	}
}

func (r *RequestStore) recordsFitLocked() bool {
	if len(r.records) > maxRequestRecords {
		r.records = r.records[:maxRequestRecords]
		return false
	}
	data, err := json.Marshal(requestHistoryDocument{
		SchemaVersion: requestHistorySchemaVersion,
		Requests:      r.records,
	})
	return err == nil && len(data) <= r.maxBytes
}

func normalizeRequestRecord(rec RequestRecord) RequestRecord {
	if rec.Items == nil {
		rec.Items = []RequestItem{}
	}
	return rec
}

func cloneRequestRecord(rec RequestRecord) RequestRecord {
	rec = normalizeRequestRecord(rec)
	rec.Items = append([]RequestItem(nil), rec.Items...)
	if rec.Items == nil {
		rec.Items = []RequestItem{}
	}
	return rec
}

func matchesRequestQuery(rec *RequestRecord, needle string) bool {
	for _, s := range []string{rec.RequestID, rec.TraceID, rec.Model, rec.Format, rec.Action, rec.Outcome} {
		if strings.Contains(strings.ToLower(s), needle) {
			return true
		}
	}
	for _, item := range rec.Items {
		for _, s := range []string{item.Original, item.Placeholder, item.Label, item.Source} {
			if strings.Contains(strings.ToLower(s), needle) {
				return true
			}
		}
	}
	return false
}
