package masking

import (
	"maps"
	"sync"
	"time"
)

const (
	maxRequestRecords      = 500
	defaultRequestPageSize = 20
	requestActiveTTL       = time.Hour
)

// RequestItem records one masked original/placeholder pair within a request.
type RequestItem struct {
	Original    string `json:"original"`
	Placeholder string `json:"placeholder,omitempty"`
	Label       string `json:"label"`
	Source      string `json:"source,omitempty"`
}

// RequestRecord summarizes one intercepted request for the control panel.
type RequestRecord struct {
	Timestamp       time.Time     `json:"timestamp"`
	RequestID       string        `json:"request_id"`
	TraceID         string        `json:"trace_id,omitempty"`
	Model           string        `json:"model"`
	Format          string        `json:"format"`
	Action          string        `json:"action,omitempty"`
	Outcome         string        `json:"outcome,omitempty"`
	StatusCode      int           `json:"status_code,omitempty"`
	Stream          bool          `json:"stream,omitempty"`
	InputTokens     int64         `json:"input_tokens,omitempty"`
	OutputTokens    int64         `json:"output_tokens,omitempty"`
	TotalTokens     int64         `json:"total_tokens,omitempty"`
	UsageReported   bool          `json:"usage_reported,omitempty"`
	GuardCalled     bool          `json:"guard_called"`
	GuardDurationMs int64         `json:"guard_duration_ms"`
	TotalMs         int64         `json:"total_ms"`
	Items           []RequestItem `json:"items"`
}

type activeRequest struct {
	record         RequestRecord
	startedAt      time.Time
	responseDoneAt time.Time
	guardDuration  time.Duration
	itemsSeen      map[string]struct{}
	counted        bool
}

// StatsSnapshot summarizes cumulative masking activity and recent request records.
type StatsSnapshot struct {
	TotalRequests        int64            `json:"total_requests"`
	RedactedRequests     int64            `json:"redacted_requests"`
	WarnedRequests       int64            `json:"warned_requests"`
	BlockedRequests      int64            `json:"blocked_requests"`
	MaskedValues         int64            `json:"masked_values"`
	RestoredPlaceholders int64            `json:"restored_placeholders"`
	ByLabel              map[string]int64 `json:"by_label"`
	BySource             map[string]int64 `json:"by_source"`
	Requests             []RequestRecord  `json:"requests"`
}

// Stats collects thread-safe runtime counters and active request timing.
// Completed request records are persisted by RequestStore.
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
	active               map[string]*activeRequest
	dirty                bool
}

// NewStats creates a new Stats tracker.
func NewStats() *Stats {
	return &Stats{
		byLabel:  make(map[string]int64),
		bySource: make(map[string]int64),
		active:   make(map[string]*activeRequest),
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
	clear(s.active)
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

// BeginRequest starts tracking one intercepted request. Repeated calls for the
// same RequestID update metadata without resetting the start time.
func (s *Stats) BeginRequest(requestID, traceID, model, format string, stream bool) {
	if requestID == "" {
		return
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneActiveLocked(now)
	if ar, ok := s.active[requestID]; ok {
		if traceID != "" {
			ar.record.TraceID = traceID
		}
		if model != "" {
			ar.record.Model = model
		}
		if format != "" {
			ar.record.Format = format
		}
		if stream {
			ar.record.Stream = true
		}
		return
	}
	s.active[requestID] = &activeRequest{
		record: RequestRecord{
			Timestamp: now,
			RequestID: requestID,
			TraceID:   traceID,
			Model:     model,
			Format:    format,
			Stream:    stream,
			Items:     []RequestItem{},
		},
		startedAt: now,
		itemsSeen: make(map[string]struct{}),
	}
}

// HasActiveRequest reports whether an in-flight request is being tracked.
func (s *Stats) HasActiveRequest(requestID string) bool {
	if requestID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.active[requestID]
	return ok
}

// RecordRequestPass records detections, masked items, and Guard inference time
// from one request interception pass.
func (s *Stats) RecordRequestPass(requestID, model, format string, action ActionPolicy, detections []Detection, items []RedactedItem, guardCalled bool, guardDuration time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ar := s.active[requestID]
	if len(detections) > 0 && (ar == nil || !ar.counted) {
		switch action {
		case ActionBlock:
			s.blockedRequests++
		case ActionWarn:
			s.warnedRequests++
		default:
			s.redactedRequests++
			s.maskedValues += int64(len(detections))
		}
		for _, d := range detections {
			s.byLabel[d.Label]++
			if d.Source != "" {
				s.bySource[d.Source]++
			}
		}
		if ar != nil {
			ar.counted = true
		}
		s.dirty = true
	}

	if ar == nil {
		return
	}
	if model != "" {
		ar.record.Model = model
	}
	if format != "" {
		ar.record.Format = format
	}
	if len(detections) > 0 {
		ar.record.Action = string(action)
		for _, item := range items {
			key := item.Original + "\x00" + item.Placeholder + "\x00" + item.Label + "\x00" + item.Source
			if _, seen := ar.itemsSeen[key]; seen {
				continue
			}
			ar.itemsSeen[key] = struct{}{}
			ar.record.Items = append(ar.record.Items, RequestItem(item))
		}
	}
	if guardCalled {
		ar.record.GuardCalled = true
		ar.guardDuration += guardDuration
		ar.record.GuardDurationMs = ar.guardDuration.Milliseconds()
	}
}

// MarkResponseRestored marks the end of non-streaming response restoration for a request.
func (s *Stats) MarkResponseRestored(requestID string) {
	if requestID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ar, ok := s.active[requestID]; ok && ar.responseDoneAt.IsZero() {
		ar.responseDoneAt = time.Now().UTC()
	}
}

// CompleteRequest finalizes one masked request record when the host reports terminal state.
// Requests without masked items are dropped.
func (s *Stats) CompleteRequest(req RequestCompletion) (RequestRecord, bool) {
	if req.RequestID == "" {
		return RequestRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ar, ok := s.active[req.RequestID]
	if !ok {
		return RequestRecord{}, false
	}
	delete(s.active, req.RequestID)

	rec := ar.record
	if req.TraceID != "" {
		rec.TraceID = req.TraceID
	}
	if req.Model != "" {
		rec.Model = req.Model
	}
	if req.SourceFormat != "" {
		rec.Format = req.SourceFormat
	}
	rec.Outcome = req.Outcome
	rec.StatusCode = req.StatusCode
	rec.Stream = rec.Stream || req.Stream

	end := ar.responseDoneAt
	if end.IsZero() {
		end = req.CompletedAt
		if end.IsZero() || end.Before(ar.startedAt) {
			end = time.Now().UTC()
		}
	}
	if ms := end.Sub(ar.startedAt).Milliseconds(); ms > 0 {
		rec.TotalMs = ms
	}
	if len(rec.Items) == 0 {
		return RequestRecord{}, false
	}
	if rec.Items == nil {
		rec.Items = []RequestItem{}
	}
	return rec, true
}

// RecordUsage accumulates token counters onto an in-flight request.
func (s *Stats) RecordUsage(usage UsageRecord) bool {
	if usage.RequestID == "" && usage.TraceID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if usage.RequestID != "" {
		if ar, ok := s.active[usage.RequestID]; ok {
			applyUsageTokens(&ar.record, usage)
			return true
		}
	}
	if usage.TraceID != "" {
		for _, ar := range s.active {
			if ar.record.TraceID == usage.TraceID {
				applyUsageTokens(&ar.record, usage)
				return true
			}
		}
	}
	return false
}

func applyUsageTokens(rec *RequestRecord, usage UsageRecord) {
	rec.InputTokens += usage.Detail.InputTokens
	rec.OutputTokens += usage.Detail.OutputTokens
	total := usage.Detail.TotalTokens
	if total == 0 {
		total = usage.Detail.InputTokens + usage.Detail.OutputTokens
	}
	rec.TotalTokens += total
	rec.UsageReported = true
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

// Snapshot returns a deep copy of current statistics counters.
func (s *Stats) Snapshot() StatsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	byLabel := make(map[string]int64, len(s.byLabel))
	maps.Copy(byLabel, s.byLabel)

	bySource := make(map[string]int64, len(s.bySource))
	maps.Copy(bySource, s.bySource)

	return StatsSnapshot{
		TotalRequests:        s.totalRequests,
		RedactedRequests:     s.redactedRequests,
		WarnedRequests:       s.warnedRequests,
		BlockedRequests:      s.blockedRequests,
		MaskedValues:         s.maskedValues,
		RestoredPlaceholders: s.restoredPlaceholders,
		ByLabel:              byLabel,
		BySource:             bySource,
		Requests:             []RequestRecord{},
	}
}

// Reset clears all counters and active request timers.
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
	clear(s.active)
	s.dirty = true
}

func (s *Stats) pruneActiveLocked(now time.Time) {
	for id, ar := range s.active {
		if now.Sub(ar.startedAt) > requestActiveTTL {
			delete(s.active, id)
		}
	}
}
