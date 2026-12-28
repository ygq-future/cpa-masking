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

// UsageRecord mirrors the subset of CPA pluginapi.UsageRecord needed for request records.
type UsageRecord struct {
	RequestID string      `json:"RequestID"`
	TraceID   string      `json:"TraceID"`
	Detail    UsageDetail `json:"Detail"`
}

// UsageDetail carries the token accounting counters reported by CPA.
type UsageDetail struct {
	InputTokens  int64 `json:"InputTokens"`
	OutputTokens int64 `json:"OutputTokens"`
	TotalTokens  int64 `json:"TotalTokens"`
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
	header  []byte // SSE fields preceding a possible block stop
}

// Service coordinates request redaction, response/SSE restoration, config persistence,
// persisted request records, stats, and AstrLink Guard lifecycle.
type Service struct {
	mu          sync.RWMutex
	requestMu   sync.Mutex
	cfg         Config
	pluginDir   string
	dataDir     string
	vaultKey    string
	ruleCount   int
	ruleSource  string
	gitleaks    *GitleaksEngine
	vault       *Vault
	history     *RequestStore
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
	history, histErr := NewRequestStore(HistoryFilePath(trimmedDataDir), MaxHistoryFileBytes)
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

	var nextHistory *RequestStore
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
		nextHistory, histErr = NewRequestStore(HistoryFilePath(trimmedDataDir), MaxHistoryFileBytes)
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
		guardConfigReusable(curCfg.AstrLinkGuard, storedCfg.AstrLinkGuard)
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

// guardConfigReusable reports whether the existing guard client can be reused
// without reloading the in-process model.
func guardConfigReusable(prev, next AstrLinkGuardConfig) bool {
	prevExternal := prev.UsesExternal()
	nextExternal := next.UsesExternal()
	if prevExternal != nextExternal {
		return false
	}
	if prevExternal {
		return reflect.DeepEqual(prev, next)
	}
	prev.ExternalEnabled, prev.Endpoint = false, ""
	next.ExternalEnabled, next.Endpoint = false, ""
	return reflect.DeepEqual(prev, next)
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
	if normalized.AstrLinkGuard.Enabled && !normalized.AstrLinkGuard.UsesExternal() {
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

// RequestHistory returns one page of persisted request records matching query.
func (s *Service) RequestHistory(limit, offset int, query string) ([]RequestRecord, int) {
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return []RequestRecord{}, 0
	}
	return history.RequestsPage(limit, offset, query)
}

// GuardHealth probes an explicit endpoint when provided, otherwise the active Guard.
func (s *Service) GuardHealth(ctx context.Context, endpoint string) GuardStatus {
	normalized, err := normalizeGuardEndpoint(endpoint)
	if err != nil {
		return GuardStatus{
			Enabled:    true,
			Mode:       "external",
			Endpoint:   strings.TrimSpace(endpoint),
			ModelState: "error",
			Error:      err.Error(),
		}
	}
	if normalized != "" {
		cfg := s.Config().AstrLinkGuard
		cfg.Enabled = true
		cfg.ExternalEnabled = true
		cfg.Endpoint = normalized
		return NewAstrLinkGuardClient(cfg).Probe(ctx)
	}
	return s.GuardStatus(ctx, true)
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

// StatsSnapshot returns runtime masking counters and persisted request records.
func (s *Service) StatsSnapshot() StatsSnapshot {
	snap := s.stats.Snapshot()
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history != nil {
		snap.Requests, _ = history.Requests(defaultRequestPageSize, "")
	} else {
		snap.Requests = []RequestRecord{}
	}
	return snap
}

// ClearRequests deletes persisted request records and rewrites history.json.
func (s *Service) ClearRequests() error {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return nil
	}
	return history.Clear()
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
	alreadyTracked := s.stats.HasActiveRequest(req.RequestID)
	s.stats.BeginRequest(req.RequestID, req.TraceID, req.Model, req.SourceFormat, req.Stream)

	var allDetections []Detection
	var allItems []RedactedItem
	var redactedPaths []string
	var guardCalled bool
	var guardDuration time.Duration
	modified := false

	var fields []requestTextField
	collectRequestFields(root, func(origin fieldOrigin, path, val string, set func(string)) {
		fields = append(fields, requestTextField{origin: origin, path: path, value: val, set: set})
	})
	if len(fields) > 0 {
		texts := make([]string, len(fields))
		for i := range fields {
			texts[i] = fields[i].value
		}
		allowGuard := countTotal || !alreadyTracked
		guardAllowed := make([]bool, len(fields))
		for i, field := range fields {
			guardAllowed[i] = allowGuard && isMessageFieldPath(field.path)
			// Never expand the scope of external inference to new fields.
			if redactor.guard.IsExternal() && field.origin == localTool {
				guardAllowed[i] = false
			}
		}
		batch := redactor.redactBatchWithMeta(ctx, texts, guardAllowed, redactor.vault.knownToolSpans(fields))
		guardCalled = batch.GuardCalled
		guardDuration = batch.GuardDuration
		for i, field := range fields {
			res := batch.Results[i]
			if res.Masked != field.value {
				field.set(res.Masked)
				modified = true
			}
			if len(res.Detections) > 0 {
				allDetections = append(allDetections, res.Detections...)
				allItems = append(allItems, res.Items...)
				redactedPaths = append(redactedPaths, field.path)
			}
		}
	}

	s.stats.RecordRequestPass(req.RequestID, req.Model, req.SourceFormat, cfg.Action, allDetections, allItems, guardCalled, guardDuration)
	if len(allDetections) == 0 {
		return RequestInterceptResponse{}, nil
	}
	s.saveStatsIfDirty()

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

func isMessageFieldPath(path string) bool {
	return strings.HasPrefix(path, "messages[") ||
		strings.HasPrefix(path, "input[") ||
		strings.HasPrefix(path, "contents[")
}

func decodeJSONObject(raw []byte) (map[string]any, bool) {
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !json.Valid(raw) || dec.Decode(&root) != nil || root == nil {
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
	if req.RequestID != "" && req.Kind != "model_list" {
		defer s.stats.MarkResponseRestored(req.RequestID)
	}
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
	return StreamChunkInterceptResponse{Body: out, DropChunk: len(out) == 0}, nil
}

// HandleRequestComplete cleans up per-request streaming state and persists its request record.
func (s *Service) HandleRequestComplete(req RequestCompletion) {
	if req.RequestID == "" {
		return
	}
	s.mu.Lock()
	delete(s.streamState, req.RequestID)
	s.mu.Unlock()

	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	rec, ok := s.stats.CompleteRequest(req)
	if !ok {
		return
	}
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return
	}
	if err := history.Add(rec); err != nil {
		s.logf("warn", "cpa-masking failed to save request record: %v", err)
	}
}

// HandleUsage attaches CPA token accounting counters to the matching request record.
func (s *Service) HandleUsage(usage UsageRecord) {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	if s.stats.RecordUsage(usage) {
		return
	}
	s.mu.RLock()
	history := s.history
	s.mu.RUnlock()
	if history == nil {
		return
	}
	if _, err := history.UpdateUsage(usage); err != nil {
		s.logf("warn", "cpa-masking failed to update request usage: %v", err)
	}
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
	// While a Claude text suffix is held, retain an unfinished SSE header
	// across hook calls. The final delta must precede every field of the
	// stop event, including comments and id, not merely its data line.
	resumed := len(st.header) > 0
	if resumed {
		chunk = append(st.header, chunk...)
		st.header = nil
	}
	trimmed := bytes.TrimSpace(chunk)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		// Bare stream records use newline separation, not SSE headers.
		if extra := flushClaudeText(st, trimmed); extra != nil {
			return append(append(extra, '\n'), chunk...), 0, true
		}
		newPayload, restored, changed, handled := s.restoreSSEJSONDelta(st, trimmed)
		if handled {
			if changed {
				return bytes.Replace(chunk, trimmed, newPayload, 1), restored, true
			}
			return chunk, restored, false
		}
		if out, count := s.vault.RestoreJSONRaw(trimmed); count > 0 {
			return bytes.Replace(chunk, trimmed, out, 1), count, true
		}
		return chunk, 0, false
	}

	lines := bytes.Split(chunk, []byte("\n"))
	anyChanged := resumed
	eventStart := 0
	totalRestored := 0

	for i, line := range lines {
		if i < len(lines)-1 && (len(line) == 0 || bytes.Equal(line, []byte("\r"))) {
			eventStart = i + 1
		}
		trimmed := bytes.TrimSpace(line)
		if !bytes.HasPrefix(trimmed, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}

		if extra := flushClaudeText(st, payload); extra != nil {
			lines[eventStart] = fmt.Appendf(nil, "event: content_block_delta\ndata: %s\n\n%s", extra, lines[eventStart])
			anyChanged = true
		}
		eventStart = i + 1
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

	if eventStart < len(lines) && len(st.pending) > 0 {
		for slot := range st.pending {
			if !strings.HasPrefix(slot, "anthropic:") {
				continue
			}
			tail := bytes.Join(lines[eventStart:], []byte("\n"))
			if len(tail) > 0 && len(tail) <= 64<<10 {
				st.header = bytes.Clone(tail)
				lines = lines[:eventStart+1]
				lines[eventStart] = nil
				anyChanged = true
			}
			break
		}
	}
	if !anyChanged {
		return chunk, totalRestored, false
	}
	return bytes.Join(lines, []byte("\n")), totalRestored, true
}

// A block stop has no text field, so insert one final delta before it.
func flushClaudeText(st *streamRestoreState, payload []byte) []byte {
	if len(st.pending) == 0 || !bytes.Contains(payload, []byte("content_block_stop")) {
		return nil
	}
	stop, ok := decodeJSONObject(payload)
	if !ok || stop["type"] != "content_block_stop" {
		return nil
	}
	slot := anthropicSlot(stop)
	held := st.pending[slot]
	if held == "" {
		return nil
	}
	delete(st.pending, slot)
	extra, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": stop["index"], "delta": map[string]any{"type": "text_delta", "text": held}})
	return extra
}

func streamIndex(m map[string]any, fallback int) int {
	if n, ok := m["index"].(json.Number); ok {
		if i, err := n.Int64(); err == nil && i >= 0 {
			return int(i)
		}
	}
	return fallback
}

func anthropicSlot(obj map[string]any) string {
	return fmt.Sprintf("anthropic:%v", obj["index"])
}

func (s *Service) restoreSSEJSONDelta(st *streamRestoreState, payload []byte) ([]byte, int, bool, bool) {
	obj, ok := decodeJSONObject(payload)
	if !ok {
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

		restore := s.vault.RestoreText
		if strings.HasPrefix(slot, "args:") {
			restore = s.vault.restoreJSONFragment
		}
		ready, hold := splitTrailingPartialPlaceholder(combined)
		emit, count := restore(ready)
		totalRestored += count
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
			ci = streamIndex(chMap, ci)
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
								if out, c := processText(fmt.Sprintf("args:%d:%d", ci, streamIndex(tcMap, ti)), args); c {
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
		if signedThinking(delta) {
			return payload, 0, false, true
		}
		if text, ok := delta["text"].(string); ok {
			if out, c := processText(anthropicSlot(obj), text); c {
				delta["text"] = out
				changed = true
			}
		}
		if pj, ok := delta["partial_json"].(string); ok {
			if out, c := processText("args:"+anthropicSlot(obj), pj); c {
				delta["partial_json"] = out
				changed = true
			}
		}
	}

	if deltaStr, ok := obj["delta"].(string); ok {
		slot := "delta"
		if obj["type"] == "response.function_call_arguments.delta" {
			slot = fmt.Sprintf("args:responses:%v", obj["output_index"])
		}
		if out, c := processText(slot, deltaStr); c {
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
				ci = streamIndex(chMap, ci)
				if reason, _ := chMap["finish_reason"].(string); reason == "" {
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
			flushSlot(anthropicSlot(obj), delta, "text")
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

type requestTextField struct {
	origin fieldOrigin
	path   string
	value  string
	set    func(string)
}

func collectRequestFields(root map[string]any, collect fieldCollector) {
	if inner, ok := root["request"].(map[string]any); ok {
		collectRequestFields(inner, collect)
	}

	if s, ok := root["instructions"].(string); ok {
		collect(messageField, "instructions", s, func(out string) { root["instructions"] = out })
	}

	if s, ok := root["prompt"].(string); ok {
		collect(messageField, "prompt", s, func(out string) { root["prompt"] = out })
	}

	if sys, ok := root["system"]; ok {
		switch v := sys.(type) {
		case string:
			collect(messageField, "system", v, func(out string) { root["system"] = out })
		case []any:
			collectContentBlocks("system", v, collect)
		}
	}

	if msgs, ok := root["messages"].([]any); ok {
		for i, m := range msgs {
			msgMap, ok := m.(map[string]any)
			if !ok {
				continue
			}
			calls, _ := msgMap["tool_calls"].([]any)
			for j, call := range calls {
				tc, _ := call.(map[string]any)
				fn, _ := tc["function"].(map[string]any)
				collectToolField(fmt.Sprintf("messages[%d].tool_calls[%d].function", i, j), fn, "arguments", collect)
			}
			prefix := fmt.Sprintf("messages[%d].content", i)
			switch content := msgMap["content"].(type) {
			case string:
				collect(messageField, prefix, content, func(out string) { msgMap["content"] = out })
			case []any:
				collectContentBlocks(prefix, content, collect)
			}
		}
	}

	if inp, ok := root["input"]; ok {
		switch v := inp.(type) {
		case string:
			collect(messageField, "input", v, func(out string) { root["input"] = out })
		case []any:
			for i, item := range v {
				itemMap, ok := item.(map[string]any)
				if !ok {
					continue
				}
				switch itemMap["type"] {
				case "function_call":
					collectToolField(fmt.Sprintf("input[%d]", i), itemMap, "arguments", collect)
					continue
				case "function_call_output":
					if outStr, ok := itemMap["output"].(string); ok {
						collect(messageField, fmt.Sprintf("input[%d].output", i), outStr, func(out string) { itemMap["output"] = out })
					}
					continue
				}
				prefix := fmt.Sprintf("input[%d].content", i)
				switch content := itemMap["content"].(type) {
				case string:
					collect(messageField, prefix, content, func(out string) { itemMap["content"] = out })
				case []any:
					collectContentBlocks(prefix, content, collect)
				}
			}
		}
	}

	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if si, ok := root[key].(map[string]any); ok {
			if parts, ok := si["parts"].([]any); ok {
				collectGeminiParts(key+".parts", parts, collect)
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
				collectGeminiParts(fmt.Sprintf("contents[%d].parts", i), parts, collect)
			}
		}
	}
}

func collectContentBlocks(prefix string, blocks []any, collect fieldCollector) {
	for i, b := range blocks {
		bMap, ok := b.(map[string]any)
		if !ok {
			continue
		}
		blockType, _ := bMap["type"].(string)
		if blockType == "thinking" || blockType == "redacted_thinking" || blockType == "image" || blockType == "image_url" {
			continue
		}
		if blockType == "tool_use" {
			collectToolField(fmt.Sprintf("%s[%d]", prefix, i), bMap, "input", collect)
			continue
		}
		if blockType == "tool_result" {
			switch content := bMap["content"].(type) {
			case string:
				collect(messageField, fmt.Sprintf("%s[%d].content", prefix, i), content, func(out string) { bMap["content"] = out })
			case []any:
				collectContentBlocks(fmt.Sprintf("%s[%d].content", prefix, i), content, collect)
			}
			continue
		}
		if text, ok := bMap["text"].(string); ok {
			collect(messageField, fmt.Sprintf("%s[%d].text", prefix, i), text, func(out string) { bMap["text"] = out })
		}
	}
}

func collectGeminiParts(prefix string, parts []any, collect fieldCollector) {
	for i, p := range parts {
		pMap, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if thought, _ := pMap["thought"].(bool); thought {
			continue
		}
		for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
			if fn, ok := pMap[key].(map[string]any); ok {
				field := "args"
				if key == "functionResponse" || key == "function_response" {
					field = "response"
				}
				collectToolField(fmt.Sprintf("%s[%d].%s", prefix, i, key), fn, field, collect)
			}
		}
		if text, ok := pMap["text"].(string); ok {
			collect(messageField, fmt.Sprintf("%s[%d].text", prefix, i), text, func(out string) { pMap["text"] = out })
		}
	}
}
