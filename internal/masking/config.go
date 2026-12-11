package masking

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ActionPolicy defines what to do when a sensitive value is detected.
type ActionPolicy string

const (
	ActionMask  ActionPolicy = "mask"
	ActionWarn  ActionPolicy = "warn"
	ActionBlock ActionPolicy = "block"
)

// CustomRule defines a user-supplied prefix or regex redaction rule.
type CustomRule struct {
	Name    string `yaml:"name" json:"name"`
	Type    string `yaml:"type" json:"type"`
	Prefix  string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
	Pattern string `yaml:"pattern,omitempty" json:"pattern,omitempty"`

	compiled *regexp.Regexp
}

// AstrLinkGuardConfig configures optional local AstrLink Guard model scanning.
type AstrLinkGuardConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	Endpoint   string   `yaml:"endpoint" json:"endpoint"`
	Threshold  float64  `yaml:"threshold" json:"threshold"`
	TimeoutMs  int      `yaml:"timeout_ms" json:"timeout_ms"`
	FailOpen   bool     `yaml:"fail_open" json:"fail_open"`
	SkipLabels []string `yaml:"skip_labels" json:"skip_labels"`
}

// ConfigField describes a plugin configuration field exposed in CPA Metadata.
type ConfigField struct {
	Name        string
	Type        string
	EnumValues  []string `json:",omitempty"`
	Description string
}

// Config is the plugin configuration parsed from CLIProxyAPI's plugins.configs.<id>
// and updated from the control panel.
type Config struct {
	RedactSecrets       bool                `yaml:"redact_secrets" json:"redact_secrets"`
	RedactPersonal      bool                `yaml:"redact_personal" json:"redact_personal"`
	RedactPublicIP      bool                `yaml:"redact_public_ip" json:"redact_public_ip"`
	CaseInsensitiveWord bool                `yaml:"case_insensitive_words" json:"case_insensitive_words"`
	Action              ActionPolicy        `yaml:"action" json:"action"`
	RedactWords         []string            `yaml:"redact_words" json:"redact_words"`
	CustomRules         []CustomRule        `yaml:"custom_rules" json:"custom_rules"`
	Allowlist           []string            `yaml:"allowlist" json:"allowlist"`
	SkipModels          []string            `yaml:"skip_models" json:"skip_models"`
	SkipFormats         []string            `yaml:"skip_formats" json:"skip_formats"`
	PlaceholderKey      string              `yaml:"placeholder_key,omitempty" json:"placeholder_key,omitempty"`
	VaultMaxEntries     int                 `yaml:"vault_max_entries" json:"vault_max_entries"`
	GitleaksTOML        string              `yaml:"gitleaks_toml" json:"gitleaks_toml"`
	AstrLinkGuard       AstrLinkGuardConfig `yaml:"astrlink_guard" json:"astrlink_guard"`
}

// DefaultConfig returns sensible Magpie-style defaults.
func DefaultConfig() Config {
	return Config{
		RedactSecrets:   true,
		RedactPersonal:  false,
		RedactPublicIP:  false,
		Action:          ActionMask,
		RedactWords:     []string{},
		CustomRules:     []CustomRule{},
		Allowlist:       []string{},
		SkipModels:      []string{},
		SkipFormats:     []string{},
		VaultMaxEntries: 10000,
		AstrLinkGuard: AstrLinkGuardConfig{
			Enabled:    false,
			Endpoint:   "http://127.0.0.1:8765/detect",
			Threshold:  0.8,
			TimeoutMs:  3000,
			FailOpen:   true,
			SkipLabels: []string{},
		},
	}
}

// ConfigFields returns CPA Management metadata descriptors for the plugin config.
func ConfigFields() []ConfigField {
	return []ConfigField{
		{Name: "redact_secrets", Type: "boolean", Description: "Mask API keys, tokens, private keys, and passwords (Gitleaks rules)."},
		{Name: "gitleaks_toml", Type: "string", Description: "Optional custom gitleaks.toml path (empty uses embedded official Gitleaks rules)."},
		{Name: "redact_personal", Type: "boolean", Description: "Mask emails, phone numbers, ID cards, and bank cards."},
		{Name: "redact_public_ip", Type: "boolean", Description: "Mask public IPv4 addresses."},
		{Name: "action", Type: "enum", EnumValues: []string{"mask", "warn", "block"}, Description: "Action when sensitive data is detected."},
		{Name: "astrlink_guard.enabled", Type: "boolean", Description: "Enable optional local AstrLink Guard model scanning."},
		{Name: "astrlink_guard.endpoint", Type: "string", Description: "Local AstrLink Guard HTTP endpoint (default http://127.0.0.1:8765/detect)."},
		{Name: "astrlink_guard.threshold", Type: "number", Description: "Minimum confidence score for AstrLink Guard spans (default 0.8)."},
	}
}

// ParseConfig parses and validates plugin YAML configuration.
func ParseConfig(raw []byte) (Config, error) {
	cfg := DefaultConfig()
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("invalid config yaml: %w", err)
		}
	}
	return ValidateConfig(cfg)
}

// ValidateConfig normalizes defaults and compiles custom rules.
func ValidateConfig(cfg Config) (Config, error) {
	if cfg.Action == "" {
		cfg.Action = ActionMask
	}
	switch cfg.Action {
	case ActionMask, ActionWarn, ActionBlock:
	default:
		return cfg, fmt.Errorf("invalid action %q: must be mask, warn, or block", cfg.Action)
	}

	if cfg.VaultMaxEntries <= 0 {
		cfg.VaultMaxEntries = 10000
	}

	cfg.GitleaksTOML = strings.TrimSpace(cfg.GitleaksTOML)
	cfg.AstrLinkGuard.Endpoint = strings.TrimSpace(cfg.AstrLinkGuard.Endpoint)
	if cfg.AstrLinkGuard.Endpoint == "" {
		cfg.AstrLinkGuard.Endpoint = "http://127.0.0.1:8765/detect"
	}
	if cfg.AstrLinkGuard.Threshold <= 0 || cfg.AstrLinkGuard.Threshold > 1.0 {
		cfg.AstrLinkGuard.Threshold = 0.8
	}
	if cfg.AstrLinkGuard.TimeoutMs <= 0 {
		cfg.AstrLinkGuard.TimeoutMs = 3000
	}

	cfg.RedactWords = normalizeStringSlice(cfg.RedactWords)
	cfg.Allowlist = normalizeStringSlice(cfg.Allowlist)
	cfg.SkipModels = normalizeStringSlice(cfg.SkipModels)
	cfg.SkipFormats = normalizeStringSlice(cfg.SkipFormats)
	cfg.AstrLinkGuard.SkipLabels = normalizeStringSlice(cfg.AstrLinkGuard.SkipLabels)

	if cfg.CustomRules == nil {
		cfg.CustomRules = []CustomRule{}
	} else {
		copied := make([]CustomRule, len(cfg.CustomRules))
		copy(copied, cfg.CustomRules)
		cfg.CustomRules = copied
	}

	for i := range cfg.CustomRules {
		r := &cfg.CustomRules[i]
		r.Name = strings.TrimSpace(r.Name)
		r.Prefix = strings.TrimSpace(r.Prefix)
		r.Pattern = strings.TrimSpace(r.Pattern)
		if r.Type == "" {
			r.Type = "CUSTOM"
		}
		r.Type = sanitizeLabel(r.Type)
		switch {
		case r.Pattern != "":
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return cfg, fmt.Errorf("custom_rules[%d] (%s): invalid regex: %w", i, r.Name, err)
			}
			r.compiled = re
		case r.Prefix != "":
			quoted := regexp.QuoteMeta(r.Prefix)
			re, err := regexp.Compile(quoted + `[A-Za-z0-9_\-\.]{4,}`)
			if err != nil {
				return cfg, fmt.Errorf("custom_rules[%d] (%s): invalid prefix: %w", i, r.Name, err)
			}
			r.compiled = re
		default:
			return cfg, fmt.Errorf("custom_rules[%d] (%s): must specify prefix or pattern", i, r.Name)
		}
	}

	return cfg, nil
}

func normalizeStringSlice(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func sanitizeLabel(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "SECRET"
	}
	return res
}
