package masking

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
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
	Name    string `json:"name"`
	Type    string `json:"type"`
	Prefix  string `json:"prefix,omitempty"`
	Pattern string `json:"pattern,omitempty"`

	compiled *regexp.Regexp
}

// AstrLinkGuardConfig configures in-process or external HTTP entity detection.
type AstrLinkGuardConfig struct {
	Enabled         bool     `json:"enabled"`
	ExternalEnabled bool     `json:"external_enabled"`
	Endpoint        string   `json:"endpoint"`
	Threshold       float64  `json:"threshold"`
	FailOpen        bool     `json:"fail_open"`
	SkipLabels      []string `json:"skip_labels"`
}

// UsesExternal reports whether the guard should call the configured external HTTP service.
func (c AstrLinkGuardConfig) UsesExternal() bool {
	return c.ExternalEnabled && strings.TrimSpace(c.Endpoint) != ""
}

// ConfigField describes a plugin configuration field exposed in CPA Metadata.
type ConfigField struct {
	Name        string
	Type        string
	EnumValues  []string `json:",omitempty"`
	Description string
}

// Config is the plugin configuration persisted in data/cpa-masking/config.json
// and updated from the control panel.
type Config struct {
	RedactSecrets       bool                `json:"redact_secrets"`
	RedactPersonal      bool                `json:"redact_personal"`
	RedactPublicIP      bool                `json:"redact_public_ip"`
	CaseInsensitiveWord bool                `json:"case_insensitive_words"`
	Action              ActionPolicy        `json:"action"`
	RedactWords         []string            `json:"redact_words"`
	CustomRules         []CustomRule        `json:"custom_rules"`
	Allowlist           []string            `json:"allowlist"`
	SkipModels          []string            `json:"skip_models"`
	SkipFormats         []string            `json:"skip_formats"`
	PlaceholderKey      string              `json:"placeholder_key,omitempty"`
	VaultMaxEntries     int                 `json:"vault_max_entries"`
	GitleaksTOML        string              `json:"gitleaks_toml"`
	AstrLinkGuard       AstrLinkGuardConfig `json:"astrlink_guard"`
}

// DefaultConfig returns sensible Magpie-style defaults.
func DefaultConfig() Config {
	return Config{
		RedactSecrets:       true,
		RedactPersonal:      true,
		CaseInsensitiveWord: true,
		RedactPublicIP:      false,
		Action:              ActionMask,
		RedactWords:         []string{},
		CustomRules:         []CustomRule{},
		Allowlist:           []string{},
		SkipModels:          []string{},
		SkipFormats:         []string{},
		VaultMaxEntries:     10000,
		AstrLinkGuard: AstrLinkGuardConfig{
			Enabled:    false,
			Threshold:  0.8,
			FailOpen:   true,
			SkipLabels: []string{},
		},
	}
}

// Clone returns a deep copy of Config with non-nil slices.
func (c Config) Clone() Config {
	out := c
	out.RedactWords = cloneStrings(c.RedactWords)
	out.Allowlist = cloneStrings(c.Allowlist)
	out.SkipModels = cloneStrings(c.SkipModels)
	out.SkipFormats = cloneStrings(c.SkipFormats)
	out.CustomRules = cloneCustomRules(c.CustomRules)
	out.AstrLinkGuard.SkipLabels = cloneStrings(c.AstrLinkGuard.SkipLabels)
	return out
}

// ConfigFields stays empty: every behavior setting lives in
// data/cpa-masking/config.json and is managed from the control panel.
func ConfigFields() []ConfigField {
	return nil
}

func normalizeGuardEndpoint(raw string) (string, error) {
	endpoint := strings.TrimSpace(raw)
	if endpoint == "" {
		return "", nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid astrlink_guard.endpoint %q: must be an http or https URL", endpoint)
	}
	return strings.TrimRight(endpoint, "/"), nil
}

// ValidateConfig normalizes defaults, forces fail-open guard safety, and compiles custom rules.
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
	endpoint, err := normalizeGuardEndpoint(cfg.AstrLinkGuard.Endpoint)
	if err != nil {
		return cfg, err
	}
	cfg.AstrLinkGuard.Endpoint = endpoint
	if cfg.AstrLinkGuard.ExternalEnabled && endpoint == "" {
		return cfg, fmt.Errorf("astrlink_guard.external_enabled requires astrlink_guard.endpoint")
	}
	if cfg.AstrLinkGuard.Threshold <= 0 || cfg.AstrLinkGuard.Threshold > 1.0 {
		cfg.AstrLinkGuard.Threshold = 0.8
	}
	cfg.AstrLinkGuard.FailOpen = true

	cfg.RedactWords = normalizeStringSlice(cfg.RedactWords)
	cfg.Allowlist = normalizeStringSlice(cfg.Allowlist)
	cfg.SkipModels = normalizeStringSlice(cfg.SkipModels)
	cfg.SkipFormats = normalizeStringSlice(cfg.SkipFormats)
	cfg.AstrLinkGuard.SkipLabels = normalizeStringSlice(cfg.AstrLinkGuard.SkipLabels)
	cfg.CustomRules = cloneCustomRules(cfg.CustomRules)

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
			re, err := regexp.Compile(quoted + `[!#$%&*+\-./0-9:=?@A-Z^_a-z|~]*`)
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

func cloneStrings(items []string) []string {
	out := make([]string, len(items))
	copy(out, items)
	return out
}

func cloneCustomRules(rules []CustomRule) []CustomRule {
	out := make([]CustomRule, len(rules))
	copy(out, rules)
	return out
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
