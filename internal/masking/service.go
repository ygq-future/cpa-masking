// Package masking implements Magpie-style reversible secret/PII redaction, Gitleaks scanning,
// AstrLink Guard integration, and the CPAMC-aligned management control panel.
package masking

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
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
	pending map[string]string
}

// Service coordinates request redaction, response/SSE restoration, config persistence,
// deduplicated history, stats, and AstrLink Guard lifecycle.
type Service struct {
	mu          sync.RWMutex
	cfg         Config
	pluginDir   string
	dataDir     string
	vaultKey    string
	ruleCount   int
	ruleSource  string
	gitleaks    *GitleaksEngine
	vault       *Vault
	history     *HistoryStore
	guard       *AstrLinkGuardClient
	redactor    *Redactor
	stats       *Stats
	streamState map[string]*streamRestoreState
	logFn       func(level, msg string)
}

// NewService constructs a Service without a persistent data directory (used by unit harnesses).
func NewService(cfg Config, pluginDir string, logFn func(level, msg string)) (*Service, error) {
	return NewServiceWithDataDir(cfg, pluginDir, "", logFn)
}

// NewServiceWithDataDir constructs a Service backed by persistent storage in dataDir.
func NewServiceWithDataDir(cfg Config, pluginDir, dataDir string, logFn func(level, msg string)) (*Service, error) {
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		return nil, err
	}
	trimmedDataDir := strings.TrimSpace(dataDir)
	eng, src, err := LoadGitleaksEngine(normalized.GitleaksTOML, pluginDir, trimmedDataDir)
	if err != nil {
		return nil, err
	}

	vaultKey := strings.TrimSpace(normalized.PlaceholderKey)
	if trimmedDataDir != "" && vaultKey == "" {
		if _, existingKey, exists, loadErr := LoadConfigFile(ConfigFilePath(trimmedDataDir)); loadErr == nil && exists && existingKey != "" {
			vaultKey = existingKey
		}
	}
	if vaultKey == "" {
		vaultKey = generateVaultKey()
	}

	vault := NewVault(vaultKey, normalized.VaultMaxEntries)
	history, histErr := NewHistoryStore(HistoryFilePath(trimmedDataDir), MaxHistoryFileBytes)
	if histErr != nil && logFn != nil {
		logFn("warn", fmt.Sprintf("cpa-masking failed to load history: %v", histErr))
	}
	for _, m := range history.AllMappings() {
		vault.Seed(m.Placeholder, m.Label, m.Original)
	}

	stats := NewStats()
	if trimmedDataDir != "" {
		if snap, exists, statsErr := LoadStatsFile(StatsFilePath(trimmedDataDir)); statsErr != nil {
			if logFn != nil {
				logFn("warn", fmt.Sprintf("cpa-masking failed to load stats: %v", statsErr))
			}
		} else if exists {
			stats.LoadSnapshot(snap)
		}
	}

	guardClient := NewAstrLinkGuardClientWithDataDir(normalized.AstrLinkGuard, trimmedDataDir)

	storedCfg := normalized.Clone()
	storedCfg.PlaceholderKey = ""
	if trimmedDataDir != "" {
		if saveErr := SaveConfigFile(ConfigFilePath(trimmedDataDir), storedCfg, vaultKey); saveErr != nil {
			return nil, saveErr
		}
	}

	s := &Service{
		cfg:         storedCfg,
		pluginDir:   pluginDir,
		dataDir:     trimmedDataDir,
		vaultKey:    vaultKey,
		ruleCount:   eng.RuleCount(),
		ruleSource:  src,
		gitleaks:    eng,
		vault:       vault,
		history:     history,
		guard:       guardClient,
		redactor:    NewRedactor(storedCfg, vault, guardClient, eng),
		stats:       stats,
		streamState: make(map[string]*streamRestoreState),
		logFn:       logFn,
	}
	s.logf("info", "cpa-masking loaded %d gitleaks rule(s) from %s", s.ruleCount, src)
	s.logf("info", "AstrLink Guard %s", guardModeSummary(storedCfg.AstrLinkGuard))
	s.prepareGuard(guardClient)
	return s, nil
}

// Reconfigure validates and compiles updated configuration before swapping active state.
func (s *Service) Reconfigure(cfg Config, pluginDir string) error {
	return s.ReconfigureWithDataDir(cfg, pluginDir, "")
}

// ReconfigureWithDataDir validates and applies updated configuration and optionally switches dataDir.
func (s *Service) ReconfigureWithDataDir(cfg Config, pluginDir, dataDir string) error {
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		return err
	}

	s.mu.RLock()
	curPluginDir := s.pluginDir
	curDataDir := s.dataDir
	curVaultKey := s.vaultKey
	curCfg := s.cfg
	oldGuard := s.guard
	s.mu.RUnlock()

	if pluginDir == "" {
		pluginDir = curPluginDir
	}
	trimmedDataDir := strings.TrimSpace(dataDir)
	if trimmedDataDir == "" {
		trimmedDataDir = curDataDir
	}
	if trimmedDataDir == "" && oldGuard != nil {
		trimmedDataDir = oldGuard.DataDir()
	}

	eng, src, err := LoadGitleaksEngine(normalized.GitleaksTOML, pluginDir, trimmedDataDir)
	if err != nil {
		return err
	}

	var nextHistory *HistoryStore
	var nextStats *Stats

	effectiveKey := strings.TrimSpace(normalized.PlaceholderKey)
	if effectiveKey == "" {
		effectiveKey = curVaultKey
	}

	switchingDataDir := trimmedDataDir != "" && trimmedDataDir != curDataDir
	if switchingDataDir {
		if effectiveKey == "" {
			if _, existingKey, exists, loadErr := LoadConfigFile(ConfigFilePath(trimmedDataDir)); loadErr == nil && exists {
				effectiveKey = existingKey
			}
		}
		if effectiveKey == "" {
			effectiveKey = generateVaultKey()
		}
		var histErr error
		nextHistory, histErr = NewHistoryStore(HistoryFilePath(trimmedDataDir), MaxHistoryFileBytes)
		if histErr != nil {
			s.logf("warn", "cpa-masking failed to load history from %s: %v", trimmedDataDir, histErr)
		}
		nextStats = NewStats()
		if snap, exists, statsErr := LoadStatsFile(StatsFilePath(trimmedDataDir)); statsErr == nil && exists {
			nextStats.LoadSnapshot(snap)
		}
	} else if effectiveKey == "" {
		effectiveKey = generateVaultKey()
	}

	storedCfg := normalized.Clone()
	storedCfg.PlaceholderKey = ""
	if trimmedDataDir != "" {
		if saveErr := SaveConfigFile(ConfigFilePath(trimmedDataDir), storedCfg, effectiveKey); saveErr != nil {
			return saveErr
		}
	}

	s.mu.Lock()
	if pluginDir != "" {
		s.pluginDir = pluginDir
	}
	if switchingDataDir {
		s.dataDir = trimmedDataDir
		s.vaultKey = effectiveKey
		s.history = nextHistory
		s.stats = nextStats
		s.vault = NewVault(effectiveKey, storedCfg.VaultMaxEntries)
		for _, m := range nextHistory.AllMappings() {
			s.vault.Seed(m.Placeholder, m.Label, m.Original)
		}
	} else if effectiveKey != "" {
		s.vaultKey = effectiveKey
	}

	reuseGuard := oldGuard != nil && trimmedDataDir == curDataDir &&
		reflect.DeepEqual(curCfg.AstrLinkGuard, storedCfg.AstrLinkGuard)
	guardClient := oldGuard
	if !reuseGuard {
		guardClient = NewAstrLinkGuardClientWithDataDir(storedCfg.AstrLinkGuard, trimmedDataDir)
	}
	s.cfg = storedCfg
	s.ruleCount = eng.RuleCount()
	s.ruleSource = src
	s.gitleaks = eng
	s.guard = guardClient
	s.redactor = NewRedactor(storedCfg, s.vault, guardClient, eng)
	s.mu.Unlock()

	s.logf("info", "cpa-masking configured with %d gitleaks rule(s) from %s", eng.RuleCount(), src)
	s.logf("info", "AstrLink Guard %s", guardModeSummary(storedCfg.AstrLinkGuard))
	if !reuseGuard {
		s.prepareGuard(guardClient)
		if oldGuard != nil {
			go func() { _ = oldGuard.Close() }()
		}
	} else if storedCfg.AstrLinkGuard.Enabled {
		s.prepareGuard(guardClient)
	}
	return nil
}

// prepareGuard loads the in-process model without blocking request handling.
func (s *Service) prepareGuard(client *AstrLinkGuardClient) {
	if client == nil || !client.cfg.Enabled || client.IsExternal() {
		return
	}
	go func() {
		if err := client.Prepare(context.Background()); err != nil {
			s.logf("warn", "cpa-masking AstrLink Guard 模型未就绪：%v", err)
			return
		}
		status := client.Status()
		s.logf("info", "cpa-masking AstrLink Guard model ready: %s %s via %s", status.Model, status.Variant, status.Engine)
	}()
}

// Close flushes pending statistics.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.saveStatsIfDirty()
	s.mu.RLock()
	guard := s.guard
	s.mu.RUnlock()
	if guard != nil {
		_ = guard.Close()
	}
}

// UpdateConfig validates and applies a new Config using the existing pluginDir and dataDir.
func (s *Service) UpdateConfig(cfg Config) error {
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		return err
	}
	if normalized.AstrLinkGuard.Enabled && normalized.AstrLinkGuard.Endpoint == "" {
		ready := guardAssetsReady(s.DataDir())
		if !ready {
			s.mu.RLock()
			current := s.guard
			s.mu.RUnlock()
			ready = current != nil && !current.IsExternal() && current.AssetsReady()
		}
		if !ready {
			s.logf("warn", "cpa-masking AstrLink Guard enable rejected: data_dir=%q assets missing", s.DataDir())
			return errors.New("AstrLink Guard 模型文件未下载，请先在面板点击“下载模型”")
		}
	}
	return s.ReconfigureWithDataDir(normalized, "", "")
}

// StartGuardDownload starts a manual model download for the in-process engine.
func (s *Service) StartGuardDownload() (GuardStatus, error) {
	s.mu.RLock()
	guard := s.guard
	s.mu.RUnlock()
	if guard == nil {
		return GuardStatus{}, errors.New("AstrLink Guard is not initialized")
	}
	if guard.IsExternal() {
		return GuardStatus{}, errors.New("当前已配置外部 AstrLink Guard 地址，无需下载本地模型")
	}
	status := guard.Status()
	if status.ModelState == "downloading" || status.ModelState == "downloaded" || status.ModelState == "ready" {
		return status, nil
	}
	go func() {
		if err := guard.Download(context.Background()); err != nil {
			s.logf("warn", "cpa-masking AstrLink Guard model download failed: %v", err)
			return
		}
		s.logf("info", "cpa-masking AstrLink Guard model downloaded")
	}()
	status = guard.Status()
	if status.ModelState != "downloading" && status.ModelState != "downloaded" && status.ModelState != "ready" {
		status.ModelState = "downloading"
	}
	return status, nil
}

// Config returns a copy of the active configuration with guaranteed non-nil slices.
func (s *Service) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.cfg.Clone()
	cfg.PlaceholderKey = ""
	return cfg
}

// DataDir returns the configured persistent data directory (empty when running in-memory).
func (s *Service) DataDir() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dataDir
}

// StorageSummary inspects persistent files in the plugin data directory.
func (s *Service) StorageSummary() StorageSummary {
	return ProbeStorage(s.DataDir())
}

// History returns deduplicated masking history entries matching query.
func (s *Service) History(limit int, query string) ([]HistoryEntry, int) {
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return []HistoryEntry{}, 0
	}
	return history.Entries(limit, query)
}

// ClearHistory deletes all persisted masking history entries.
func (s *Service) ClearHistory() error {
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return nil
	}
	return history.Clear()
}

// GuardStatus reports the active guard state.
func (s *Service) GuardStatus(ctx context.Context, probe bool) GuardStatus {
	cfg := s.Config().AstrLinkGuard
	s.mu.RLock()
	guard := s.guard
	s.mu.RUnlock()
	if guard != nil {
		var status GuardStatus
		if probe && guard.IsExternal() {
			status = guard.Probe(ctx)
		} else {
			status = guard.Status()
		}
		status.Enabled = cfg.Enabled
		return status
	}
	return GuardStatus{
		Enabled:     cfg.Enabled,
		Mode:        "builtin",
		ModelState:  "absent",
		WorkerState: "in-process",
	}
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

// ClearVault empties all in-memory placeholder mappings and any buffered stream state.
func (s *Service) ClearVault() {
	s.vault.Clear()
	s.mu.Lock()
	clear(s.streamState)
	s.mu.Unlock()
}

// StatsSnapshot returns runtime masking counters and recent events.
func (s *Service) StatsSnapshot() StatsSnapshot {
	return s.stats.Snapshot()
}

// ResetStats clears runtime statistics and updates stats.json when configured.
func (s *Service) ResetStats() {
	s.stats.Reset()
	s.saveStatsIfDirty()
}

func (s *Service) saveStatsIfDirty() {
	s.mu.RLock()
	dataDir := s.dataDir
	stats := s.stats
	s.mu.RUnlock()
	if dataDir == "" || stats == nil || !stats.Dirty() {
		return
	}
	if err := SaveStatsFile(StatsFilePath(dataDir), stats.Snapshot()); err != nil {
		s.logf("warn", "cpa-masking failed to save stats: %v", err)
		return
	}
	stats.MarkClean()
}

// Preview runs redaction and restoration on sample text using an isolated temporary vault.
func (s *Service) Preview(ctx context.Context, text string, overrideCfg *Config) (PreviewResult, error) {
	s.mu.RLock()
	cfg := s.cfg
	pluginDir := s.pluginDir
	dataDir := s.dataDir
	eng := s.gitleaks
	activeGuard := s.guard
	activeCfg := s.cfg
	s.mu.RUnlock()

	if overrideCfg != nil {
		validated, err := ValidateConfig(*overrideCfg)
		if err != nil {
			return PreviewResult{}, err
		}
		if validated.GitleaksTOML != cfg.GitleaksTOML {
			loaded, _, loadErr := LoadGitleaksEngine(validated.GitleaksTOML, pluginDir, dataDir)
			if loadErr != nil {
				return PreviewResult{}, loadErr
			}
			eng = loaded
		}
		cfg = validated
	}

	tmpVault := NewVault(cfg.PlaceholderKey, cfg.VaultMaxEntries)
	tmpGuard := activeGuard
	closeTmpGuard := false
	if tmpGuard == nil || !reflect.DeepEqual(activeCfg.AstrLinkGuard, cfg.AstrLinkGuard) {
		tmpGuard = NewAstrLinkGuardClientWithDataDir(cfg.AstrLinkGuard, dataDir)
		closeTmpGuard = true
		if cfg.AstrLinkGuard.Enabled {
			_ = tmpGuard.Prepare(ctx)
		}
	}
	if closeTmpGuard {
		defer func() { _ = tmpGuard.Close() }()
	}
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
	history := s.history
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
	var allItems []RedactedItem
	var redactedPaths []string
	modified := false

	redactString := func(path, val string) (string, error) {
		out, dets, items, _, err := redactor.redactWithDetails(ctx, val)
		if err != nil {
			return val, err
		}
		if len(dets) > 0 {
			allDetections = append(allDetections, dets...)
			allItems = append(allItems, items...)
			redactedPaths = append(redactedPaths, path)
			if out != val {
				modified = true
			}
		}
		return out, nil
	}

	if err := walkAndRedactRequest(root, redactString); err != nil {
		s.saveStatsIfDirty()
		return RequestInterceptResponse{}, err
	}

	if len(allDetections) == 0 {
		s.saveStatsIfDirty()
		return RequestInterceptResponse{}, nil
	}

	s.stats.RecordDetections(req.RequestID, req.Model, req.SourceFormat, cfg.Action, allDetections, redactedPaths)
	s.saveStatsIfDirty()

	if history != nil && len(allItems) > 0 {
		histInputs := make([]HistoryRecordInput, 0, len(allItems))
		for _, item := range allItems {
			histInputs = append(histInputs, HistoryRecordInput{
				Original:    item.Original,
				Placeholder: item.Placeholder,
				Label:       item.Label,
				Source:      item.Source,
				Action:      string(cfg.Action),
				Model:       req.Model,
				Format:      req.SourceFormat,
			})
		}
		if err := history.Record(histInputs); err != nil {
			s.logf("warn", "cpa-masking failed to save history: %v", err)
		}
	}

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
	s.saveStatsIfDirty()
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
		s.saveStatsIfDirty()
		s.logf("info", "masking restored %d placeholder(s) in stream %s", restoredCount, req.RequestID)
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
	trimmed := bytes.TrimSpace(chunk)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		newPayload, restored, changed, handled := s.restoreSSEJSONDelta(st, trimmed)
		if handled {
			if changed {
				return newPayload, restored, true
			}
			return chunk, restored, false
		}
		if out, count := s.vault.RestoreJSONRaw(trimmed); count > 0 {
			return out, count, true
		}
		return chunk, 0, false
	}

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
	finished := false
	totalRestored := 0

	if st.pending == nil {
		st.pending = make(map[string]string, 4)
	}
	processText := func(slot, str string) (string, bool) {
		handled = true
		combined := st.pending[slot] + str
		delete(st.pending, slot)

		restored, count := s.vault.RestoreText(combined)
		totalRestored += count
		emit, hold := splitTrailingPartialPlaceholder(restored)
		if hold != "" {
			st.pending[slot] = hold
		}
		if count > 0 || emit != str {
			return emit, true
		}
		return str, false
	}

	if choices, ok := obj["choices"].([]any); ok {
		for ci, ch := range choices {
			chMap, ok := ch.(map[string]any)
			if !ok {
				continue
			}
			if reason, ok := chMap["finish_reason"].(string); ok && reason != "" {
				finished = true
			}
			if delta, ok := chMap["delta"].(map[string]any); ok {
				if content, ok := delta["content"].(string); ok {
					if out, c := processText(fmt.Sprintf("content:%d", ci), content); c {
						delta["content"] = out
						changed = true
					}
				}
				for _, key := range []string{"reasoning_content", "reasoning"} {
					if reasoning, ok := delta[key].(string); ok {
						if out, c := processText(fmt.Sprintf("%s:%d", key, ci), reasoning); c {
							delta[key] = out
							changed = true
						}
					}
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for ti, tc := range tcs {
						tcMap, ok := tc.(map[string]any)
						if !ok {
							continue
						}
						if fn, ok := tcMap["function"].(map[string]any); ok {
							if args, ok := fn["arguments"].(string); ok {
								if out, c := processText(fmt.Sprintf("args:%d:%d", ci, ti), args); c {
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
			if out, c := processText("anthropic:text", text); c {
				delta["text"] = out
				changed = true
			}
		}
		if pj, ok := delta["partial_json"].(string); ok {
			if out, c := processText("anthropic:partial_json", pj); c {
				delta["partial_json"] = out
				changed = true
			}
		}
	}

	if deltaStr, ok := obj["delta"].(string); ok {
		if out, c := processText("delta", deltaStr); c {
			obj["delta"] = out
			changed = true
		}
	}

	if cands, ok := obj["candidates"].([]any); ok {
		for ci, cand := range cands {
			candMap, ok := cand.(map[string]any)
			if !ok {
				continue
			}
			if content, ok := candMap["content"].(map[string]any); ok {
				if parts, ok := content["parts"].([]any); ok {
					for pi, part := range parts {
						partMap, ok := part.(map[string]any)
						if !ok {
							continue
						}
						if thought, _ := partMap["thought"].(bool); thought {
							continue
						}
						if text, ok := partMap["text"].(string); ok {
							if out, c := processText(fmt.Sprintf("gemini:%d:%d", ci, pi), text); c {
								partMap["text"] = out
								changed = true
							}
						}
					}
				}
			}
		}
	}

	if finished && len(st.pending) > 0 {
		flushSlot := func(slot string, target map[string]any, key string) {
			held := st.pending[slot]
			if held == "" {
				return
			}
			existing, _ := target[key].(string)
			target[key] = existing + held
			delete(st.pending, slot)
			changed = true
		}
		if choices, ok := obj["choices"].([]any); ok {
			for ci, ch := range choices {
				chMap, ok := ch.(map[string]any)
				if !ok {
					continue
				}
				delta, ok := chMap["delta"].(map[string]any)
				if !ok {
					continue
				}
				flushSlot(fmt.Sprintf("content:%d", ci), delta, "content")
				flushSlot(fmt.Sprintf("reasoning_content:%d", ci), delta, "reasoning_content")
				flushSlot(fmt.Sprintf("reasoning:%d", ci), delta, "reasoning")
			}
		}
		if delta, ok := obj["delta"].(map[string]any); ok {
			flushSlot("anthropic:text", delta, "text")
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
