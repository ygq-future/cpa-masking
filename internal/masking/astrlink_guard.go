package masking

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	externalGuardDetectTimeout  = 5 * time.Second
	externalGuardHealthTimeout  = 2 * time.Second
	externalGuardMaxConcurrency = 8
)

// AstrLinkGuardClient runs the in-process guard engine or calls an external HTTP endpoint.
type AstrLinkGuardClient struct {
	cfg        AstrLinkGuardConfig
	skipLabels map[string]struct{}
	dataDir    string
	local      localGuard
	httpClient *http.Client

	probeMu   sync.RWMutex
	lastProbe *GuardStatus
}

// GuardStatus reports the active guard mode and health.
type GuardStatus struct {
	Enabled       bool   `json:"enabled"`
	Reachable     bool   `json:"reachable"`
	Mode          string `json:"mode"`
	Endpoint      string `json:"endpoint,omitempty"`
	LatencyMs     int64  `json:"latency_ms,omitempty"`
	Model         string `json:"model,omitempty"`
	Variant       string `json:"variant,omitempty"`
	Error         string `json:"error,omitempty"`
	RuntimeReady  bool   `json:"runtime_ready"`
	RuntimeDetail string `json:"runtime_detail,omitempty"`
	WorkerState   string `json:"worker_state"`
	ModelState    string `json:"model_state,omitempty"`
	Progress      int    `json:"progress,omitempty"`
	Downloaded    int64  `json:"downloaded_bytes,omitempty"`
	Total         int64  `json:"total_bytes,omitempty"`
	Stage         string `json:"stage,omitempty"`
	Engine        string `json:"engine,omitempty"`
	ModelDir      string `json:"model_dir,omitempty"`
}

func normalizeGuardSkipLabels(items []string) map[string]struct{} {
	skip := make(map[string]struct{}, len(items))
	for _, label := range items {
		label = strings.ToLower(strings.TrimSpace(label))
		if label != "" {
			skip[label] = struct{}{}
		}
	}
	return skip
}

func normalizeGuardThreshold(threshold float64) float64 {
	if threshold <= 0 || threshold > 1 {
		return 0.8
	}
	return threshold
}

// NewAstrLinkGuardClient creates a client for the in-process or external HTTP engine.
func NewAstrLinkGuardClient(cfg AstrLinkGuardConfig) *AstrLinkGuardClient {
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	client := &AstrLinkGuardClient{
		cfg:        cfg,
		skipLabels: normalizeGuardSkipLabels(cfg.SkipLabels),
	}
	if cfg.UsesExternal() {
		client.httpClient = &http.Client{Timeout: externalGuardDetectTimeout}
	}
	return client
}

// NewAstrLinkGuardClientWithDataDir creates a client backed by the model stored under dataDir
// or an external HTTP endpoint when cfg.Endpoint is set.
func NewAstrLinkGuardClientWithDataDir(cfg AstrLinkGuardConfig, dataDir string) *AstrLinkGuardClient {
	client := NewAstrLinkGuardClient(cfg)
	client.dataDir = strings.TrimSpace(dataDir)
	if !client.IsExternal() {
		client.local = newLocalGuardEngine(cfg, client.dataDir)
	}
	return client
}

// IsExternal reports whether the client targets an external HTTP AstrLink Guard endpoint.
func (c *AstrLinkGuardClient) IsExternal() bool {
	return c != nil && c.cfg.UsesExternal()
}

// Prepare loads the in-process model when the guard is enabled.
func (c *AstrLinkGuardClient) Prepare(ctx context.Context) error {
	if c == nil || !c.cfg.Enabled || c.IsExternal() || c.local == nil {
		return nil
	}
	return c.local.Prepare(ctx)
}

// Download fetches the model files without enabling the engine.
func (c *AstrLinkGuardClient) Download(ctx context.Context) error {
	if c == nil {
		return errors.New("AstrLink Guard in-process engine is unavailable")
	}
	if c.IsExternal() {
		return errors.New("当前已配置外部 AstrLink Guard 地址，无需下载本地模型")
	}
	if c.local == nil {
		return errors.New("AstrLink Guard in-process engine is unavailable")
	}
	return c.local.Download(ctx)
}

// DataDir returns the model data directory used by the client.
func (c *AstrLinkGuardClient) DataDir() string {
	if c == nil {
		return ""
	}
	return c.dataDir
}

// AssetsReady reports whether the model files are present and verified.
func (c *AstrLinkGuardClient) AssetsReady() bool {
	if c == nil {
		return false
	}
	if c.IsExternal() {
		return true
	}
	return guardAssetsReady(c.dataDir)
}

// Close releases the in-process model.
func (c *AstrLinkGuardClient) Close() error {
	if c == nil || c.local == nil {
		return nil
	}
	return c.local.Close()
}

// Status reports the active engine state.
func (c *AstrLinkGuardClient) Status() GuardStatus {
	if c == nil {
		return GuardStatus{Mode: "builtin", ModelState: "absent"}
	}
	if c.IsExternal() {
		c.probeMu.RLock()
		last := c.lastProbe
		c.probeMu.RUnlock()
		if last != nil {
			status := *last
			status.Enabled = c.cfg.Enabled
			return status
		}
		return GuardStatus{
			Enabled:       c.cfg.Enabled,
			Reachable:     true,
			Mode:          "external",
			Endpoint:      c.cfg.Endpoint,
			RuntimeReady:  true,
			RuntimeDetail: "外部 HTTP 服务",
			WorkerState:   "external",
			ModelState:    "ready",
			Stage:         "外部 HTTP 服务",
			Engine:        "http",
		}
	}
	if c.local == nil {
		return GuardStatus{Mode: "builtin", ModelState: "absent"}
	}
	return c.local.Status()
}

// Probe checks the external AstrLink Guard /health endpoint when running in external mode.
func (c *AstrLinkGuardClient) Probe(ctx context.Context) GuardStatus {
	if c == nil || !c.IsExternal() {
		return c.Status()
	}
	status := GuardStatus{
		Enabled:       c.cfg.Enabled,
		Mode:          "external",
		Endpoint:      c.cfg.Endpoint,
		RuntimeDetail: "外部 HTTP 服务",
		WorkerState:   "external",
		Engine:        "http",
	}

	healthURL := deriveGuardHealthURL(c.cfg.Endpoint)
	probeCtx, cancel := context.WithTimeout(ctx, externalGuardHealthTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		status.ModelState = "error"
		status.Error = err.Error()
		c.setLastProbe(status)
		return status
	}

	client := &http.Client{Timeout: externalGuardHealthTimeout}
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		status.ModelState = "error"
		status.Error = err.Error()
		c.setLastProbe(status)
		return status
	}
	defer func() { _ = resp.Body.Close() }()
	status.LatencyMs = time.Since(started).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		status.ModelState = "error"
		status.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		c.setLastProbe(status)
		return status
	}

	var payload struct {
		Status  string `json:"status"`
		Model   string `json:"model"`
		Variant string `json:"variant"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		status.ModelState = "error"
		status.Error = fmt.Sprintf("invalid health JSON: %v", err)
		c.setLastProbe(status)
		return status
	}

	reachable := strings.EqualFold(payload.Status, "ok") || payload.Status == ""
	status.Reachable = reachable
	status.RuntimeReady = reachable
	status.Model = payload.Model
	status.Variant = payload.Variant
	if reachable {
		status.ModelState = "ready"
		status.Stage = "外部服务在线"
	} else {
		status.ModelState = "error"
		status.Error = fmt.Sprintf("guard status %q", payload.Status)
	}
	c.setLastProbe(status)
	return status
}

func (c *AstrLinkGuardClient) setLastProbe(status GuardStatus) {
	c.probeMu.Lock()
	copyStatus := status
	c.lastProbe = &copyStatus
	c.probeMu.Unlock()
}

// guardModeSummary describes the active detection path for startup logs.
func guardModeSummary(cfg AstrLinkGuardConfig) string {
	if !cfg.Enabled {
		return "disabled"
	}
	if cfg.UsesExternal() {
		return fmt.Sprintf("enabled: external http (%s)", strings.TrimSpace(cfg.Endpoint))
	}
	return "enabled: in-process (ONNX Runtime preferred, Go fallback)"
}

// Detect runs the in-process model or external HTTP service and returns UTF-8 byte spans.
func (c *AstrLinkGuardClient) Detect(ctx context.Context, text string) ([]Span, error) {
	if c == nil || !c.cfg.Enabled || strings.TrimSpace(text) == "" {
		return nil, nil
	}
	out, err := c.DetectBatch(ctx, []string{text})
	if len(out) == 0 {
		return nil, err
	}
	return out[0], err
}

// DetectBatch runs the in-process model or external HTTP service over every
// non-empty text. Identical texts are detected once; the in-process model
// infers all texts in row batches, while external requests run concurrently.
func (c *AstrLinkGuardClient) DetectBatch(ctx context.Context, texts []string) ([][]Span, error) {
	out := make([][]Span, len(texts))
	if c == nil || !c.cfg.Enabled || len(texts) == 0 {
		return out, nil
	}
	unique := make([]string, 0, len(texts))
	refs := make([]int, len(texts))
	index := make(map[string]int, len(texts))
	for i, text := range texts {
		refs[i] = -1
		if strings.TrimSpace(text) == "" {
			continue
		}
		if u, ok := index[text]; ok {
			refs[i] = u
			continue
		}
		u := len(unique)
		index[text] = u
		unique = append(unique, text)
		refs[i] = u
	}
	if len(unique) == 0 {
		return out, nil
	}

	var uniqueSpans [][]Span
	var err error
	switch {
	case c.IsExternal():
		uniqueSpans, err = c.detectExternalBatch(ctx, unique)
	case c.local == nil:
		return out, errGuardNotReady
	default:
		uniqueSpans, err = c.local.DetectBatch(ctx, unique)
	}
	for i, u := range refs {
		if u >= 0 && u < len(uniqueSpans) {
			out[i] = uniqueSpans[u]
		}
	}
	return out, err
}

type guardDetectRequest struct {
	Text      string  `json:"text"`
	Threshold float64 `json:"threshold"`
}

type guardSpan struct {
	Start int     `json:"start"`
	End   int     `json:"end"`
	Label string  `json:"label"`
	Score float64 `json:"score"`
}

type guardDetectResponse struct {
	Spans      []guardSpan `json:"spans"`
	OffsetUnit string      `json:"offset_unit,omitempty"`
}

func (c *AstrLinkGuardClient) detectExternal(ctx context.Context, text string) ([]Span, error) {
	reqBody, err := json.Marshal(guardDetectRequest{
		Text:      text,
		Threshold: c.cfg.Threshold,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	httpClient := c.httpClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: externalGuardDetectTimeout}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("astrlink_guard request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("astrlink_guard returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed guardDetectResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("astrlink_guard decode failed: %w", err)
	}
	if len(parsed.Spans) == 0 {
		return nil, nil
	}

	var runeOffsets []int
	if !strings.EqualFold(parsed.OffsetUnit, "byte") {
		runeOffsets = buildRuneByteOffsets(text)
	}

	threshold := normalizeGuardThreshold(c.cfg.Threshold)

	out := make([]Span, 0, len(parsed.Spans))
	for _, sp := range parsed.Spans {
		if sp.Score < threshold {
			continue
		}
		rawLabel := strings.ToLower(strings.TrimSpace(sp.Label))
		mappedLabel := mapGuardLabel(sp.Label)
		if _, ignored := c.skipLabels[rawLabel]; ignored {
			continue
		}
		if _, ignored := c.skipLabels[strings.ToLower(mappedLabel)]; ignored {
			continue
		}

		start, end := sp.Start, sp.End
		if runeOffsets != nil {
			if start < 0 || end > len(runeOffsets)-1 || start >= end {
				continue
			}
			start = runeOffsets[start]
			end = runeOffsets[end]
		} else if start < 0 || end > len(text) || start >= end {
			continue
		}

		out = append(out, Span{
			Start:  start,
			End:    end,
			Label:  mappedLabel,
			Source: "astrlink_guard",
			Score:  sp.Score,
		})
	}
	return out, nil
}

func (c *AstrLinkGuardClient) detectExternalBatch(ctx context.Context, texts []string) ([][]Span, error) {
	out := make([][]Span, len(texts))
	if len(texts) == 1 {
		spans, err := c.detectExternal(ctx, texts[0])
		out[0] = spans
		return out, err
	}

	sem := make(chan struct{}, min(len(texts), externalGuardMaxConcurrency))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}

launch:
	for i, text := range texts {
		if err := ctx.Err(); err != nil {
			recordErr(err)
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			recordErr(ctx.Err())
			break launch
		}
		wg.Add(1)
		go func(idx int, value string) {
			defer wg.Done()
			defer func() { <-sem }()
			spans, err := c.detectExternal(ctx, value)
			if err != nil {
				recordErr(err)
				return
			}
			out[idx] = spans
		}(i, text)
	}
	wg.Wait()
	return out, firstErr
}

func deriveGuardHealthURL(detectEndpoint string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(detectEndpoint), "/")
	if strings.HasSuffix(trimmed, "/detect") {
		return strings.TrimSuffix(trimmed, "/detect") + "/health"
	}
	return trimmed + "/health"
}

func buildRuneByteOffsets(s string) []int {
	offsets := make([]int, 0, utf8.RuneCountInString(s)+1)
	for i := range s {
		offsets = append(offsets, i)
	}
	offsets = append(offsets, len(s))
	return offsets
}

func mapGuardLabel(label string) string {
	label = strings.TrimSpace(label)
	switch label {
	case "private_person":
		return "PERSON"
	case "private_address":
		return "ADDRESS"
	case "private_date":
		return "DATE_OF_BIRTH"
	case "private_phone", "phone":
		return "PHONE"
	case "private_email", "email":
		return "EMAIL"
	case "account", "account_number":
		return "ACCOUNT"
	case "payment_card":
		return "PAYMENT_CARD"
	case "common_secret", "secret":
		return "SECRET"
	case "ip_address":
		return "IP_ADDRESS"
	case "url":
		return "URL"
	default:
		return strings.ToUpper(label)
	}
}
