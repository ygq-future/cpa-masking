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
	"time"
	"unicode/utf8"
)

const defaultGuardEndpoint = "http://127.0.0.1:8765/detect"

// AstrLinkGuardClient calls a local AstrLink Guard HTTP inference worker.
type AstrLinkGuardClient struct {
	cfg        AstrLinkGuardConfig
	httpClient *http.Client
	skipLabels map[string]struct{}
	endpointFn func() string
}

// GuardHealth reports the connectivity and model metadata of the AstrLink Guard worker.
type GuardHealth struct {
	Enabled   bool   `json:"enabled"`
	Reachable bool   `json:"reachable"`
	Endpoint  string `json:"endpoint"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
	Model     string `json:"model,omitempty"`
	Variant   string `json:"variant,omitempty"`
	Error     string `json:"error,omitempty"`
}

// NewAstrLinkGuardClient creates a client for the optional local AstrLink Guard service.
func NewAstrLinkGuardClient(cfg AstrLinkGuardConfig) *AstrLinkGuardClient {
	return NewAstrLinkGuardClientWithResolver(cfg, nil)
}

// NewAstrLinkGuardClientWithResolver creates a client that resolves its endpoint dynamically when endpointFn is provided.
func NewAstrLinkGuardClientWithResolver(cfg AstrLinkGuardConfig, endpointFn func() string) *AstrLinkGuardClient {
	skip := make(map[string]struct{}, len(cfg.SkipLabels))
	for _, l := range cfg.SkipLabels {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" {
			skip[l] = struct{}{}
		}
	}
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &AstrLinkGuardClient{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: timeout,
		},
		skipLabels: skip,
		endpointFn: endpointFn,
	}
}

func (c *AstrLinkGuardClient) resolveEndpoint() string {
	if c.endpointFn != nil {
		return strings.TrimSpace(c.endpointFn())
	}
	return strings.TrimSpace(c.cfg.Endpoint)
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

// Detect sends text to the local AstrLink Guard worker and returns UTF-8 byte spans.
func (c *AstrLinkGuardClient) Detect(ctx context.Context, text string) ([]Span, error) {
	if c == nil || !c.cfg.Enabled || strings.TrimSpace(text) == "" {
		return nil, nil
	}

	endpoint := c.resolveEndpoint()
	if endpoint == "" {
		return nil, errors.New("astrlink_guard local worker is not running")
	}

	reqBody, err := json.Marshal(guardDetectRequest{
		Text:      text,
		Threshold: c.cfg.Threshold,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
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

	out := make([]Span, 0, len(parsed.Spans))
	for _, sp := range parsed.Spans {
		if sp.Score < c.cfg.Threshold {
			continue
		}
		if _, ignored := c.skipLabels[strings.ToLower(strings.TrimSpace(sp.Label))]; ignored {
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
			Label:  mapGuardLabel(sp.Label),
			Source: "astrlink_guard",
			Score:  sp.Score,
		})
	}
	return out, nil
}

// CheckGuardHealth probes the local AstrLink Guard /health endpoint.
func CheckGuardHealth(ctx context.Context, cfg AstrLinkGuardConfig) GuardHealth {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = "http://127.0.0.1:8765/detect"
	}
	res := GuardHealth{
		Enabled:  cfg.Enabled,
		Endpoint: endpoint,
	}

	healthURL := deriveGuardHealthURL(endpoint)
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 2 * time.Second
	}

	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer func() { _ = resp.Body.Close() }()
	res.LatencyMs = time.Since(started).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		res.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return res
	}

	var payload struct {
		Status  string `json:"status"`
		Model   string `json:"model"`
		Variant string `json:"variant"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		res.Error = fmt.Sprintf("invalid health JSON: %v", err)
		return res
	}

	res.Reachable = strings.EqualFold(payload.Status, "ok") || payload.Status == ""
	res.Model = payload.Model
	res.Variant = payload.Variant
	if !res.Reachable {
		res.Error = fmt.Sprintf("guard status %q", payload.Status)
	}
	return res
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
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "common_secret", "secret", "credential":
		return "SECRET"
	case "private_person", "person", "name":
		return "PERSON"
	case "private_date", "date":
		return "DATE"
	case "address", "location":
		return "ADDRESS"
	case "account", "username":
		return "ACCOUNT"
	case "email":
		return "EMAIL"
	case "phone", "phone_number":
		return "PHONE"
	case "ip_address", "ip":
		return "IP"
	case "url":
		return "URL"
	default:
		return sanitizeLabel(label)
	}
}
