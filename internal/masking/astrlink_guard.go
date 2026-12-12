package masking

import (
	"context"
	"errors"
	"strings"
)

// AstrLinkGuardClient runs the in-process guard engine.
type AstrLinkGuardClient struct {
	cfg        AstrLinkGuardConfig
	skipLabels map[string]struct{}
	dataDir    string
	local      localGuard
}

// GuardStatus reports the active guard mode and health.
type GuardStatus struct {
	Enabled       bool   `json:"enabled"`
	Reachable     bool   `json:"reachable"`
	Mode          string `json:"mode"`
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
	EngineVersion string `json:"engine_version,omitempty"`
	ModelDir      string `json:"model_dir,omitempty"`
}

// NewAstrLinkGuardClient creates a client for the in-process engine.
func NewAstrLinkGuardClient(cfg AstrLinkGuardConfig) *AstrLinkGuardClient {
	skip := make(map[string]struct{}, len(cfg.SkipLabels))
	for _, l := range cfg.SkipLabels {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" {
			skip[l] = struct{}{}
		}
	}
	return &AstrLinkGuardClient{
		cfg:        cfg,
		skipLabels: skip,
	}
}

// NewAstrLinkGuardClientWithDataDir creates a client backed by the model stored under dataDir.
func NewAstrLinkGuardClientWithDataDir(cfg AstrLinkGuardConfig, dataDir string) *AstrLinkGuardClient {
	client := NewAstrLinkGuardClient(cfg)
	client.dataDir = strings.TrimSpace(dataDir)
	client.local = newLocalGuardEngine(cfg, client.dataDir)
	return client
}

// Prepare loads the in-process model when the guard is enabled.
func (c *AstrLinkGuardClient) Prepare(ctx context.Context) error {
	if c == nil || !c.cfg.Enabled || c.local == nil {
		return nil
	}
	return c.local.Prepare(ctx)
}

// Download fetches the model files without enabling the engine.
func (c *AstrLinkGuardClient) Download(ctx context.Context) error {
	if c == nil || c.local == nil {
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
	return c != nil && guardAssetsReady(c.dataDir)
}

// Close releases the in-process model.
func (c *AstrLinkGuardClient) Close() error {
	if c == nil || c.local == nil {
		return nil
	}
	return c.local.Close()
}

// Status reports the in-process engine state.
func (c *AstrLinkGuardClient) Status() GuardStatus {
	if c == nil || c.local == nil {
		return GuardStatus{Mode: "builtin", ModelState: "absent"}
	}
	return c.local.Status()
}

// guardModeSummary describes the active detection path for startup logs.
func guardModeSummary(cfg AstrLinkGuardConfig) string {
	if !cfg.Enabled {
		return "disabled"
	}
	return "enabled: in-process go int8"
}

// Detect runs the in-process model and returns UTF-8 byte spans.
func (c *AstrLinkGuardClient) Detect(ctx context.Context, text string) ([]Span, error) {
	if c == nil || !c.cfg.Enabled || strings.TrimSpace(text) == "" {
		return nil, nil
	}
	if c.local == nil {
		return nil, errGuardNotReady
	}
	return c.local.Detect(ctx, text)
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
