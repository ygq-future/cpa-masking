package masking

import (
	"maps"
	"sync"
	"time"
)

const maxRecentEvents = 50

// RecentEvent records non-sensitive metadata for one masking interception event.
type RecentEvent struct {
	Timestamp time.Time `json:"timestamp"`
	RequestID string    `json:"request_id"`
	Model     string    `json:"model"`
	Format    string    `json:"format"`
	Action    string    `json:"action"`
	Count     int       `json:"count"`
	Labels    []string  `json:"labels"`
	Paths     []string  `json:"paths"`
}

// StatsSnapshot summarizes cumulative masking activity without exposing secret values.
type StatsSnapshot struct {
	TotalRequests        int64            `json:"total_requests"`
	RedactedRequests     int64            `json:"redacted_requests"`
	WarnedRequests       int64            `json:"warned_requests"`
	BlockedRequests      int64            `json:"blocked_requests"`
	MaskedValues         int64            `json:"masked_values"`
	RestoredPlaceholders int64            `json:"restored_placeholders"`
	ByLabel              map[string]int64 `json:"by_label"`
	BySource             map[string]int64 `json:"by_source"`
	Recent               []RecentEvent    `json:"recent"`
}

// Stats collects thread-safe runtime telemetry for the control panel.
type Stats struct {
	mu                   sync.Mutex
	totalRequests        int64
	redactedRequests     int64
	warnedRequests       int64
	blockedRequests      int64
	maskedValues         int64
	restoredPlaceholders int64
	byLabel              map[string]int64
	bySource             map[string]int64
	recent               []RecentEvent
	dirty                bool
}

// NewStats creates a new Stats tracker.
func NewStats() *Stats {
	return &Stats{
		byLabel:  make(map[string]int64),
		bySource: make(map[string]int64),
		recent:   make([]RecentEvent, 0, maxRecentEvents),
	}
}

// LoadSnapshot hydrates persisted counters from disk without marking dirty.
func (s *Stats) LoadSnapshot(snap StatsSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalRequests = snap.TotalRequests
	s.redactedRequests = snap.RedactedRequests
	s.warnedRequests = snap.WarnedRequests
	s.blockedRequests = snap.BlockedRequests
	s.maskedValues = snap.MaskedValues
	s.restoredPlaceholders = snap.RestoredPlaceholders
	clear(s.byLabel)
	maps.Copy(s.byLabel, snap.ByLabel)
	clear(s.bySource)
	maps.Copy(s.bySource, snap.BySource)
	if len(snap.Recent) > 0 {
		s.recent = make([]RecentEvent, min(len(snap.Recent), maxRecentEvents))
		copy(s.recent, snap.Recent)
	} else {
		s.recent = s.recent[:0]
	}
	s.dirty = false
}

// Dirty reports whether counters changed since the last MarkClean or LoadSnapshot.
func (s *Stats) Dirty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dirty
}

// MarkClean clears the dirty flag after stats persistence succeeds.
func (s *Stats) MarkClean() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = false
}

// RecordInspected increments the total inspected request counter.
func (s *Stats) RecordInspected() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalRequests++
	s.dirty = true
}

// RecordDetections records detections from one request interception pass.
func (s *Stats) RecordDetections(requestID, model, format string, action ActionPolicy, detections []Detection, paths []string) {
	if len(detections) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	switch action {
	case ActionBlock:
		s.blockedRequests++
	case ActionWarn:
		s.warnedRequests++
	default:
		s.redactedRequests++
		s.maskedValues += int64(len(detections))
	}

	labelSet := make(map[string]struct{}, len(detections))
	labels := make([]string, 0, len(detections))
	for _, d := range detections {
		s.byLabel[d.Label]++
		if d.Source != "" {
			s.bySource[d.Source]++
		}
		if _, seen := labelSet[d.Label]; !seen {
			labelSet[d.Label] = struct{}{}
			labels = append(labels, d.Label)
		}
	}

	copiedPaths := append([]string(nil), paths...)
	if copiedPaths == nil {
		copiedPaths = []string{}
	}

	ev := RecentEvent{
		Timestamp: time.Now().UTC(),
		RequestID: requestID,
		Model:     model,
		Format:    format,
		Action:    string(action),
		Count:     len(detections),
		Labels:    labels,
		Paths:     copiedPaths,
	}
	s.recent = append([]RecentEvent{ev}, s.recent...)
	if len(s.recent) > maxRecentEvents {
		s.recent = s.recent[:maxRecentEvents]
	}
	s.dirty = true
}

// RecordRestore increments the count of restored placeholders across JSON and SSE responses.
func (s *Stats) RecordRestore(count int) {
	if count <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.restoredPlaceholders += int64(count)
	s.dirty = true
}

// Snapshot returns a deep copy of current statistics.
func (s *Stats) Snapshot() StatsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	byLabel := make(map[string]int64, len(s.byLabel))
	maps.Copy(byLabel, s.byLabel)

	bySource := make(map[string]int64, len(s.bySource))
	maps.Copy(bySource, s.bySource)

	recent := make([]RecentEvent, len(s.recent))
	copy(recent, s.recent)

	return StatsSnapshot{
		TotalRequests:        s.totalRequests,
		RedactedRequests:     s.redactedRequests,
		WarnedRequests:       s.warnedRequests,
		BlockedRequests:      s.blockedRequests,
		MaskedValues:         s.maskedValues,
		RestoredPlaceholders: s.restoredPlaceholders,
		ByLabel:              byLabel,
		BySource:             bySource,
		Recent:               recent,
	}
}

// Reset clears all counters and recent events.
func (s *Stats) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalRequests = 0
	s.redactedRequests = 0
	s.warnedRequests = 0
	s.blockedRequests = 0
	s.maskedValues = 0
	s.restoredPlaceholders = 0
	clear(s.byLabel)
	clear(s.bySource)
	s.recent = s.recent[:0]
	s.dirty = true
}
