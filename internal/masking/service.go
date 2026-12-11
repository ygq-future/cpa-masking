// Package masking implements Magpie-style reversible secret/PII redaction, Gitleaks scanning,
// AstrLink Guard integration, and the CPAMC-aligned management control panel.
package masking

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// RequestInterceptRequest mirrors CPA pluginapi.RequestInterceptRequest.
type RequestInterceptRequest struct {
	RequestID      string         `json:"RequestID"`
	TraceID        string         `json:"TraceID"`
	SourceFormat   string         `json:"SourceFormat"`
	ToFormat       string         `json:"ToFormat"`
	Model          string         `json:"Model"`
	RequestedModel string         `json:"RequestedModel"`
	Stream         bool           `json:"Stream"`
	Headers        http.Header    `json:"Headers"`
	Body           []byte         `json:"Body"`
	CallerScope    string         `json:"CallerScope"`
	Metadata       map[string]any `json:"Metadata"`
}

// RequestInterceptResponse mirrors CPA pluginapi.RequestInterceptResponse.
type RequestInterceptResponse struct {
	Path            string      `json:"path,omitempty"`
	Headers         http.Header `json:"Headers,omitempty"`
	Body            []byte      `json:"Body,omitempty"`
	ClearHeaders    []string    `json:"ClearHeaders,omitempty"`
	Terminate       bool        `json:"Terminate,omitempty"`
	TerminateScope  string      `json:"TerminateScope,omitempty"`
	StatusCode      int         `json:"StatusCode,omitempty"`
	ResponseHeaders http.Header `json:"ResponseHeaders,omitempty"`
	ResponseBody    []byte      `json:"ResponseBody,omitempty"`
}

// ResponseInterceptRequest mirrors CPA pluginapi.ResponseInterceptRequest.
type ResponseInterceptRequest struct {
	Kind            string         `json:"Kind"`
	RequestID       string         `json:"RequestID"`
	SourceFormat    string         `json:"SourceFormat"`
	Model           string         `json:"Model"`
	RequestedModel  string         `json:"RequestedModel"`
	Stream          bool           `json:"Stream"`
	RequestHeaders  http.Header    `json:"RequestHeaders"`
	ResponseHeaders http.Header    `json:"ResponseHeaders"`
	OriginalRequest []byte         `json:"OriginalRequest"`
	RequestBody     []byte         `json:"RequestBody"`
	Body            []byte         `json:"Body"`
	StatusCode      int            `json:"StatusCode"`
	Metadata        map[string]any `json:"Metadata"`
}

// ResponseInterceptResponse mirrors CPA pluginapi.ResponseInterceptResponse.
type ResponseInterceptResponse struct {
	Headers      http.Header `json:"Headers,omitempty"`
	Body         []byte      `json:"Body,omitempty"`
	ClearHeaders []string    `json:"ClearHeaders,omitempty"`
}

// StreamChunkInterceptRequest mirrors CPA pluginapi.StreamChunkInterceptRequest.
type StreamChunkInterceptRequest struct {
	RequestID       string         `json:"RequestID"`
	SourceFormat    string         `json:"SourceFormat"`
	Model           string         `json:"Model"`
	RequestedModel  string         `json:"RequestedModel"`
	RequestHeaders  http.Header    `json:"RequestHeaders"`
	ResponseHeaders http.Header    `json:"ResponseHeaders"`
	OriginalRequest []byte         `json:"OriginalRequest"`
	RequestBody     []byte         `json:"RequestBody"`
	Body            []byte         `json:"Body"`
	ChunkIndex      int            `json:"ChunkIndex"`
	Metadata        map[string]any `json:"Metadata"`
}

// StreamChunkInterceptResponse mirrors CPA pluginapi.StreamChunkInterceptResponse.
type StreamChunkInterceptResponse struct {
	Headers      http.Header `json:"Headers,omitempty"`
	Body         []byte      `json:"Body,omitempty"`
	ClearHeaders []string    `json:"ClearHeaders,omitempty"`
	DropChunk    bool        `json:"DropChunk,omitempty"`
}

// RequestCompletion mirrors CPA pluginapi.RequestCompletion.
type RequestCompletion struct {
	RequestID      string         `json:"RequestID"`
	TraceID        string         `json:"TraceID"`
	SourceFormat   string         `json:"SourceFormat"`
	Model          string         `json:"Model"`
	RequestedModel string         `json:"RequestedModel"`
	Stream         bool           `json:"Stream"`
	Outcome        string         `json:"Outcome"`
	StatusCode     int            `json:"StatusCode"`
	Error          string         `json:"Error"`
	StartedAt      time.Time      `json:"StartedAt"`
	CompletedAt    time.Time      `json:"CompletedAt"`
	Metadata       map[string]any `json:"Metadata"`
}

// PreviewResult summarizes a live dry-run redaction + round-trip restoration.
type PreviewResult struct {
	Masked     string      `json:"masked"`
	Restored   string      `json:"restored"`
	Action     string      `json:"action"`
	Detections []Detection `json:"detections"`
	GuardError string      `json:"guard_error,omitempty"`
}

type streamRestoreState struct {
	mu      sync.Mutex
	pending string
}

// Service coordinates request redaction, response/SSE restoration, config updates, and stats.
type Service struct {
	mu          sync.RWMutex
	cfg         Config
	pluginDir   string
	ruleCount   int
	ruleSource  string
	gitleaks    *GitleaksEngine
	vault       *Vault
	redactor    *Redactor
	stats       *Stats
	streamState map[string]*streamRestoreState
	logFn       func(level, msg string)
}

// NewService constructs a Service resolving Gitleaks rules from pluginDir.
func NewService(cfg Config, pluginDir string, logFn func(level, msg string)) (*Service, error) {
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	eng, src, err := LoadGitleaksEngine(normalized.GitleaksTOML, pluginDir)
	if err != nil {
		return nil, err
	}
	vault := NewVault(normalized.PlaceholderKey, normalized.VaultMaxEntries)
	guard := NewAstrLinkGuardClient(normalized.AstrLinkGuard)
	s := &Service{
		cfg:         normalized,
		pluginDir:   pluginDir,
		ruleCount:   eng.RuleCount(),
		ruleSource:  src,
		gitleaks:    eng,
		vault:       vault,
		redactor:    NewRedactor(normalized, vault, guard, eng),
		stats:       NewStats(),
		streamState: make(map[string]*streamRestoreState),
		logFn:       logFn,
	}
	s.logf("info", "cpa-masking loaded %d gitleaks rule(s) from %s", s.ruleCount, src)
	return s, nil
}

// Reconfigure validates and compiles updated configuration before swapping active state.
func (s *Service) Reconfigure(cfg Config, pluginDir string) error {
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		return err
	}
	if pluginDir == "" {
		s.mu.RLock()
		pluginDir = s.pluginDir
		s.mu.RUnlock()
	}
	eng, src, err := LoadGitleaksEngine(normalized.GitleaksTOML, pluginDir)
	if err != nil {
		return err
	}
	guard := NewAstrLinkGuardClient(normalized.AstrLinkGuard)

	s.mu.Lock()
	defer s.mu.Unlock()
	if pluginDir != "" {
		s.pluginDir = pluginDir
	}
	if normalized.PlaceholderKey == "" && s.cfg.PlaceholderKey != "" {
		normalized.PlaceholderKey = s.cfg.PlaceholderKey
	}
	s.cfg = normalized
	s.ruleCount = eng.RuleCount()
	s.ruleSource = src
	s.gitleaks = eng
	s.redactor = NewRedactor(normalized, s.vault, guard, eng)
	s.logf("info", "cpa-masking configured with %d gitleaks rule(s) from %s", s.ruleCount, src)
	return nil
}

// UpdateConfig validates and applies a new Config using the existing pluginDir.
func (s *Service) UpdateConfig(cfg Config) error {
	return s.Reconfigure(cfg, "")
}

// Config returns a copy of the active configuration.
func (s *Service) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg
	cfg.RedactWords = append([]string(nil), s.cfg.RedactWords...)
	cfg.Allowlist = append([]string(nil), s.cfg.Allowlist...)
	cfg.SkipModels = append([]string(nil), s.cfg.SkipModels...)
	cfg.SkipFormats = append([]string(nil), s.cfg.SkipFormats...)
	cfg.CustomRules = append([]CustomRule(nil), s.cfg.CustomRules...)
	cfg.AstrLinkGuard.SkipLabels = append([]string(nil), s.cfg.AstrLinkGuard.SkipLabels...)
	return cfg
}

// RuleInfo returns the compiled Gitleaks rule count and source description.
func (s *Service) RuleInfo() (int, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ruleCount, s.ruleSource
}

// VaultEntries returns the current number of placeholder mappings stored in memory.
func (s *Service) VaultEntries() int {
	return s.vault.Len()
}

// ClearVault empties all in-memory placeholder mappings.
func (s *Service) ClearVault() {
	s.vault.Clear()
}

// StatsSnapshot returns runtime masking counters and recent events.
func (s *Service) StatsSnapshot() StatsSnapshot {
	return s.stats.Snapshot()
}

// ResetStats clears runtime statistics.
func (s *Service) ResetStats() {
	s.stats.Reset()
}

// Preview runs redaction and restoration on sample text using an isolated temporary vault.
func (s *Service) Preview(ctx context.Context, text string, overrideCfg *Config) (PreviewResult, error) {
	s.mu.RLock()
	cfg := s.cfg
	pluginDir := s.pluginDir
	eng := s.gitleaks
	s.mu.RUnlock()

	if overrideCfg != nil {
		validated, err := ValidateConfig(*overrideCfg)
		if err != nil {
			return PreviewResult{}, err
		}
		if validated.GitleaksTOML != cfg.GitleaksTOML {
			loaded, _, loadErr := LoadGitleaksEngine(validated.GitleaksTOML, pluginDir)
			if loadErr != nil {
				return PreviewResult{}, loadErr
			}
			eng = loaded
		}
		cfg = validated
	}

	tmpVault := NewVault(cfg.PlaceholderKey, cfg.VaultMaxEntries)
	tmpGuard := NewAstrLinkGuardClient(cfg.AstrLinkGuard)
	tmpRedactor := NewRedactor(cfg, tmpVault, tmpGuard, eng)

	masked, detections, guardErr, err := tmpRedactor.redactWithMeta(ctx, text)
	if err != nil {
		return PreviewResult{
			Masked:     text,
			Restored:   text,
			Action:     string(cfg.Action),
			Detections: []Detection{},
			GuardError: guardErr,
		}, err
	}
	if detections == nil {
		detections = []Detection{}
	}
	restored, _ := tmpVault.RestoreText(masked)
	return PreviewResult{
		Masked:     masked,
		Restored:   restored,
		Action:     string(cfg.Action),
		Detections: detections,
		GuardError: guardErr,
	}, nil
}

func (s *Service) logf(level, format string, args ...any) {
	if s.logFn != nil {
		s.logFn(level, fmt.Sprintf(format, args...))
	}
}

func (s *Service) shouldSkip(cfg Config, model, format string) bool {
	for _, m := range cfg.SkipModels {
		if strings.EqualFold(strings.TrimSpace(m), strings.TrimSpace(model)) {
			return true
		}
	}
	for _, f := range cfg.SkipFormats {
		if strings.EqualFold(strings.TrimSpace(f), strings.TrimSpace(format)) {
			return true
		}
	}
	return false
}

// InterceptRequest scans and redacts sensitive fields in the client-format JSON request body.
func (s *Service) InterceptRequest(ctx context.Context, req RequestInterceptRequest, countTotal bool) (RequestInterceptResponse, error) {
	s.mu.RLock()
	cfg := s.cfg
	redactor := s.redactor
	s.mu.RUnlock()

	if len(req.Body) == 0 || s.shouldSkip(cfg, req.Model, req.SourceFormat) {
		return RequestInterceptResponse{}, nil
	}

	root, ok := decodeJSONObject(req.Body)
	if !ok {
		return RequestInterceptResponse{}, nil
	}

	if countTotal {
		s.stats.RecordInspected()
	}

	var allDetections []Detection
	var redactedPaths []string
	modified := false

	redactString := func(path, val string) (string, error) {
		out, dets, err := redactor.RedactText(ctx, val)
		if err != nil {
			return val, err
		}
		if len(dets) > 0 {
			allDetections = append(allDetections, dets...)
			redactedPaths = append(redactedPaths, path)
			if out != val {
				modified = true
			}
		}
		return out, nil
	}

	if err := walkAndRedactRequest(root, redactString); err != nil {
		return buildTerminatedJSONResponse(
			http.StatusServiceUnavailable,
			"privacy_guard_unavailable",
			"cpa-masking held this request back because astrlink_guard is unavailable: "+err.Error(),
		)
	}

	if len(allDetections) == 0 {
		return RequestInterceptResponse{}, nil
	}

	s.stats.RecordDetections(req.RequestID, req.Model, req.SourceFormat, cfg.Action, allDetections, redactedPaths)

	switch cfg.Action {
	case ActionBlock:
		first := allDetections[0]
		msg := fmt.Sprintf(
			"cpa-masking blocked this request: detected %d sensitive value(s) including %s (%s, %d chars). Nothing was sent upstream.",
			len(allDetections), first.Label, first.Prefix, first.Length,
		)
		s.logf("warn", "masking blocked request %s: %d detection(s) in %s", req.RequestID, len(allDetections), strings.Join(redactedPaths, ", "))
		return buildTerminatedJSONResponse(http.StatusBadRequest, "privacy_policy_blocked", msg)

	case ActionWarn:
		s.logf("warn", "masking warn-only on request %s: %d detection(s) in %s", req.RequestID, len(allDetections), strings.Join(redactedPaths, ", "))
		return RequestInterceptResponse{}, nil

	default:
		if !modified {
			return RequestInterceptResponse{}, nil
		}
		newBody, err := json.Marshal(root)
		if err != nil {
			return RequestInterceptResponse{}, err
		}
		s.logf("info", "masking redacted %d value(s) across %d field(s): %s", len(allDetections), len(redactedPaths), strings.Join(redactedPaths, ", "))
		return RequestInterceptResponse{Body: newBody}, nil
	}
}

func decodeJSONObject(raw []byte) (map[string]any, bool) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return nil, false
	}
	return root, true
}

func buildTerminatedJSONResponse(status int, errType, message string) (RequestInterceptResponse, error) {
	errBody, err := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":    errType,
			"message": message,
		},
	})
	if err != nil {
		return RequestInterceptResponse{}, err
	}
	return RequestInterceptResponse{
		Terminate:  true,
		StatusCode: status,
		ResponseHeaders: http.Header{
			"Content-Type": []string{"application/json"},
		},
		ResponseBody: errBody,
	}, nil
}

// InterceptResponse restores placeholders in non-streaming responses.
func (s *Service) InterceptResponse(_ context.Context, req ResponseInterceptRequest) (ResponseInterceptResponse, error) {
	if len(req.Body) == 0 {
		return ResponseInterceptResponse{}, nil
	}
	if req.Kind != "" && req.Kind != "execution" {
		return ResponseInterceptResponse{}, nil
	}

	restored, count := s.vault.RestoreJSONRaw(req.Body)
	if count == 0 {
		return ResponseInterceptResponse{}, nil
	}
	s.stats.RecordRestore(count)
	s.logf("info", "masking restored %d placeholder(s) in response %s", count, req.RequestID)
	return ResponseInterceptResponse{Body: restored}, nil
}

// InterceptStreamChunk restores placeholders in streaming SSE chunks, handling split placeholders.
func (s *Service) InterceptStreamChunk(_ context.Context, req StreamChunkInterceptRequest) (StreamChunkInterceptResponse, error) {
	if req.ChunkIndex < 0 || len(req.Body) == 0 || s.vault.Len() == 0 {
		return StreamChunkInterceptResponse{}, nil
	}

	st := s.getStreamState(req.RequestID)
	st.mu.Lock()
	defer st.mu.Unlock()

	out, restoredCount, changed := s.restoreSSEChunk(st, req.Body)
	if restoredCount > 0 {
		s.stats.RecordRestore(restoredCount)
	}
	if !changed {
		return StreamChunkInterceptResponse{}, nil
	}
	return StreamChunkInterceptResponse{Body: out}, nil
}

// HandleRequestComplete cleans up per-request streaming state.
func (s *Service) HandleRequestComplete(req RequestCompletion) {
	if req.RequestID == "" {
		return
	}
	s.mu.Lock()
	delete(s.streamState, req.RequestID)
	s.mu.Unlock()
}

func (s *Service) getStreamState(requestID string) *streamRestoreState {
	s.mu.RLock()
	st, ok := s.streamState[requestID]
	s.mu.RUnlock()
	if ok {
		return st
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok = s.streamState[requestID]; ok {
		return st
	}
	st = &streamRestoreState{}
	s.streamState[requestID] = st
	return st
}

func (s *Service) restoreSSEChunk(st *streamRestoreState, chunk []byte) ([]byte, int, bool) {
	lines := bytes.Split(chunk, []byte("\n"))
	anyChanged := false
	totalRestored := 0

	for i, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if !bytes.HasPrefix(trimmed, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}

		if newPayload, restored, changed, handled := s.restoreSSEJSONDelta(st, payload); handled {
			totalRestored += restored
			if changed {
				lines[i] = append([]byte("data: "), newPayload...)
				anyChanged = true
			}
			continue
		}

		if restored, count := s.vault.RestoreJSONRaw(payload); count > 0 {
			totalRestored += count
			lines[i] = append([]byte("data: "), restored...)
			anyChanged = true
		}
	}

	if !anyChanged {
		return chunk, totalRestored, false
	}
	return bytes.Join(lines, []byte("\n")), totalRestored, true
}

func (s *Service) restoreSSEJSONDelta(st *streamRestoreState, payload []byte) ([]byte, int, bool, bool) {
	var obj map[string]any
	if err := json.Unmarshal(payload, &obj); err != nil {
		return payload, 0, false, false
	}

	changed := false
	handled := false
	totalRestored := 0

	processText := func(str string) (string, bool) {
		handled = true
		combined := st.pending + str
		st.pending = ""

		restored, count := s.vault.RestoreText(combined)
		totalRestored += count
		emit, hold := splitTrailingPartialPlaceholder(restored)
		st.pending = hold
		if count > 0 || emit != str {
			return emit, true
		}
		return str, false
	}

	if choices, ok := obj["choices"].([]any); ok {
		for _, ch := range choices {
			chMap, ok := ch.(map[string]any)
			if !ok {
				continue
			}
			if delta, ok := chMap["delta"].(map[string]any); ok {
				if content, ok := delta["content"].(string); ok {
					if out, c := processText(content); c {
						delta["content"] = out
						changed = true
					}
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						tcMap, ok := tc.(map[string]any)
						if !ok {
							continue
						}
						if fn, ok := tcMap["function"].(map[string]any); ok {
							if args, ok := fn["arguments"].(string); ok {
								if out, c := processText(args); c {
									fn["arguments"] = out
									changed = true
								}
							}
						}
					}
				}
			}
		}
	}

	if delta, ok := obj["delta"].(map[string]any); ok {
		if text, ok := delta["text"].(string); ok {
			if out, c := processText(text); c {
				delta["text"] = out
				changed = true
			}
		}
		if pj, ok := delta["partial_json"].(string); ok {
			if out, c := processText(pj); c {
				delta["partial_json"] = out
				changed = true
			}
		}
	}

	if deltaStr, ok := obj["delta"].(string); ok {
		if out, c := processText(deltaStr); c {
			obj["delta"] = out
			changed = true
		}
	}

	if cands, ok := obj["candidates"].([]any); ok {
		for _, cand := range cands {
			candMap, ok := cand.(map[string]any)
			if !ok {
				continue
			}
			if content, ok := candMap["content"].(map[string]any); ok {
				if parts, ok := content["parts"].([]any); ok {
					for _, part := range parts {
						partMap, ok := part.(map[string]any)
						if !ok {
							continue
						}
						if thought, _ := partMap["thought"].(bool); thought {
							continue
						}
						if text, ok := partMap["text"].(string); ok {
							if out, c := processText(text); c {
								partMap["text"] = out
								changed = true
							}
						}
					}
				}
			}
		}
	}

	if !changed {
		return payload, totalRestored, false, handled
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return payload, totalRestored, false, handled
	}
	return out, totalRestored, true, handled
}

func splitTrailingPartialPlaceholder(s string) (emit string, hold string) {
	if idx := strings.LastIndex(s, "{{"); idx >= 0 {
		tail := s[idx:]
		if len(tail) <= 96 && !strings.Contains(tail, "}}") {
			valid := true
			for _, r := range tail[2:] {
				if !isPlaceholderBodyRune(r) {
					valid = false
					break
				}
			}
			if valid {
				return s[:idx], tail
			}
		}
	}
	if strings.HasSuffix(s, "{") {
		return s[:len(s)-1], "{"
	}
	return s, ""
}

func isPlaceholderBodyRune(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == ' ' || r == '}'
}

func walkAndRedactRequest(root map[string]any, fn func(path, s string) (string, error)) error {
	if inner, ok := root["request"].(map[string]any); ok {
		if err := walkAndRedactRequest(inner, fn); err != nil {
			return err
		}
	}

	if s, ok := root["instructions"].(string); ok {
		out, err := fn("instructions", s)
		if err != nil {
			return err
		}
		root["instructions"] = out
	}

	if s, ok := root["prompt"].(string); ok {
		out, err := fn("prompt", s)
		if err != nil {
			return err
		}
		root["prompt"] = out
	}

	if sys, ok := root["system"]; ok {
		switch v := sys.(type) {
		case string:
			out, err := fn("system", v)
			if err != nil {
				return err
			}
			root["system"] = out
		case []any:
			if err := redactContentBlocks("system", v, fn); err != nil {
				return err
			}
		}
	}

	if msgs, ok := root["messages"].([]any); ok {
		for i, m := range msgs {
			msgMap, ok := m.(map[string]any)
			if !ok {
				continue
			}
			prefix := fmt.Sprintf("messages[%d].content", i)
			switch content := msgMap["content"].(type) {
			case string:
				out, err := fn(prefix, content)
				if err != nil {
					return err
				}
				msgMap["content"] = out
			case []any:
				if err := redactContentBlocks(prefix, content, fn); err != nil {
					return err
				}
			}
		}
	}

	if inp, ok := root["input"]; ok {
		switch v := inp.(type) {
		case string:
			out, err := fn("input", v)
			if err != nil {
				return err
			}
			root["input"] = out
		case []any:
			for i, item := range v {
				itemMap, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if itemType, _ := itemMap["type"].(string); itemType == "function_call_output" {
					if outStr, ok := itemMap["output"].(string); ok {
						out, err := fn(fmt.Sprintf("input[%d].output", i), outStr)
						if err != nil {
							return err
						}
						itemMap["output"] = out
					}
					continue
				}
				prefix := fmt.Sprintf("input[%d].content", i)
				switch content := itemMap["content"].(type) {
				case string:
					out, err := fn(prefix, content)
					if err != nil {
						return err
					}
					itemMap["content"] = out
				case []any:
					if err := redactContentBlocks(prefix, content, fn); err != nil {
						return err
					}
				}
			}
		}
	}

	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if si, ok := root[key].(map[string]any); ok {
			if parts, ok := si["parts"].([]any); ok {
				if err := redactGeminiParts(key+".parts", parts, fn); err != nil {
					return err
				}
			}
		}
	}

	if contents, ok := root["contents"].([]any); ok {
		for i, c := range contents {
			cMap, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if parts, ok := cMap["parts"].([]any); ok {
				if err := redactGeminiParts(fmt.Sprintf("contents[%d].parts", i), parts, fn); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func redactContentBlocks(prefix string, blocks []any, fn func(path, s string) (string, error)) error {
	for i, b := range blocks {
		bMap, ok := b.(map[string]any)
		if !ok {
			continue
		}
		blockType, _ := bMap["type"].(string)
		if blockType == "thinking" || blockType == "redacted_thinking" || blockType == "image" || blockType == "image_url" || blockType == "tool_use" {
			continue
		}
		if blockType == "tool_result" {
			switch content := bMap["content"].(type) {
			case string:
				out, err := fn(fmt.Sprintf("%s[%d].content", prefix, i), content)
				if err != nil {
					return err
				}
				bMap["content"] = out
			case []any:
				if err := redactContentBlocks(fmt.Sprintf("%s[%d].content", prefix, i), content, fn); err != nil {
					return err
				}
			}
			continue
		}
		if text, ok := bMap["text"].(string); ok {
			out, err := fn(fmt.Sprintf("%s[%d].text", prefix, i), text)
			if err != nil {
				return err
			}
			bMap["text"] = out
		}
	}
	return nil
}

func redactGeminiParts(prefix string, parts []any, fn func(path, s string) (string, error)) error {
	for i, p := range parts {
		pMap, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if thought, _ := pMap["thought"].(bool); thought {
			continue
		}
		if text, ok := pMap["text"].(string); ok {
			out, err := fn(fmt.Sprintf("%s[%d].text", prefix, i), text)
			if err != nil {
				return err
			}
			pMap["text"] = out
		}
	}
	return nil
}
