package masking

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	// PluginID is the default CPA plugin identifier and management route namespace.
	PluginID = "cpa-masking"
	// MgmtBase is the base path for plugin-owned management API endpoints.
	MgmtBase = "/v0/management/plugins/" + PluginID
	// PanelResourcePath is the unauthenticated static HTML panel route under /v0/resource/plugins/<id>/.
	PanelResourcePath = "/panel"
)

//go:embed assets/panel.html
var panelHTML []byte

// PanelHTML returns the embedded static control panel HTML bytes.
func PanelHTML() []byte {
	return panelHTML
}

// ManagementResult describes an HTTP response returned by HandleManagement.
type ManagementResult struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

// ManagementError represents a structured HTTP/RPC failure from management endpoints.
type ManagementError struct {
	Code       string
	Message    string
	HTTPStatus int
}

func (e *ManagementError) Error() string {
	return e.Message
}

// DashboardResponse is returned by GET /v0/management/plugins/cpa-masking/dashboard.
type DashboardResponse struct {
	Version         string         `json:"version"`
	Config          Config         `json:"config"`
	Fields          []ConfigField  `json:"fields,omitempty"`
	RuleCount       int            `json:"rule_count"`
	RuleSource      string         `json:"rule_source"`
	VaultEntries    int            `json:"vault_entries"`
	VaultMaxEntries int            `json:"vault_max_entries"`
	Stats           StatsSnapshot  `json:"stats"`
	Guard           GuardStatus    `json:"guard"`
	Storage         StorageSummary `json:"storage"`
}

// HandleManagement dispatches plugin-owned management and browser resource HTTP requests.
func (s *Service) HandleManagement(
	ctx context.Context,
	method string,
	path string,
	query url.Values,
	body []byte,
	pluginVersion string,
) (ManagementResult, error) {
	cleanPath := strings.TrimRight(path, "/")
	if cleanPath == "" {
		cleanPath = "/"
	}

	switch {
	case method == http.MethodGet && (cleanPath == PanelResourcePath || isPluginResourcePanelPath(cleanPath)):
		return ManagementResult{
			StatusCode: http.StatusOK,
			Headers: map[string][]string{
				"Content-Type":  {"text/html; charset=utf-8"},
				"Cache-Control": {"no-store"},
			},
			Body: panelHTML,
		}, nil

	case method == http.MethodGet && cleanPath == MgmtBase+"/status":
		ruleCount, ruleSource := s.RuleInfo()
		return jsonManagementResult(http.StatusOK, map[string]any{
			"name":           PluginID,
			"version":        pluginVersion,
			"abi_version":    1,
			"schema_version": 6,
			"data_dir":       s.DataDir(),
			"rule_count":     ruleCount,
			"rule_source":    ruleSource,
			"vault_entries":  s.VaultEntries(),
		})

	case method == http.MethodGet && cleanPath == MgmtBase+"/dashboard":
		cfg := s.Config()
		ruleCount, ruleSource := s.RuleInfo()
		checkGuard := query.Get("check_guard") == "1" || strings.EqualFold(query.Get("check_guard"), "true")
		guardStatus := s.GuardStatus(ctx, checkGuard)
		return jsonManagementResult(http.StatusOK, DashboardResponse{
			Version:         pluginVersion,
			Config:          cfg,
			Fields:          ConfigFields(),
			RuleCount:       ruleCount,
			RuleSource:      ruleSource,
			VaultEntries:    s.VaultEntries(),
			VaultMaxEntries: cfg.VaultMaxEntries,
			Stats:           s.StatsSnapshot(),
			Guard:           guardStatus,
			Storage:         s.StorageSummary(),
		})

	case method == http.MethodGet && cleanPath == MgmtBase+"/settings":
		ruleCount, ruleSource := s.RuleInfo()
		return jsonManagementResult(http.StatusOK, map[string]any{
			"config":      s.Config(),
			"fields":      ConfigFields(),
			"rule_count":  ruleCount,
			"rule_source": ruleSource,
		})

	case method == http.MethodPut && cleanPath == MgmtBase+"/settings":
		var nextCfg Config
		if err := json.Unmarshal(body, &nextCfg); err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "invalid_request",
				Message:    fmt.Sprintf("invalid settings JSON: %v", err),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		if err := s.UpdateConfig(nextCfg); err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "invalid_config",
				Message:    err.Error(),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		ruleCount, ruleSource := s.RuleInfo()
		return jsonManagementResult(http.StatusOK, map[string]any{
			"config":      s.Config(),
			"rule_count":  ruleCount,
			"rule_source": ruleSource,
			"guard":       s.GuardStatus(ctx, false),
			"storage":     s.StorageSummary(),
		})

	case method == http.MethodPost && cleanPath == MgmtBase+"/preview":
		var req struct {
			Text   string  `json:"text"`
			Config *Config `json:"config,omitempty"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "invalid_request",
				Message:    fmt.Sprintf("invalid preview JSON: %v", err),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		res, err := s.Preview(ctx, req.Text, req.Config)
		if err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "preview_failed",
				Message:    err.Error(),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		return jsonManagementResult(http.StatusOK, res)

	case method == http.MethodGet && cleanPath == MgmtBase+"/history":
		histLimit := parsePositiveInt(query.Get("limit"), defaultRequestPageSize, 500)
		histOffset := parsePositiveInt(query.Get("offset"), 0, 1_000_000)
		requests, total := s.RequestHistory(histLimit, histOffset, query.Get("q"))
		return jsonManagementResult(http.StatusOK, map[string]any{
			"requests": requests,
			"total":    total,
			"offset":   histOffset,
			"limit":    histLimit,
			"has_more": histOffset+len(requests) < total,
			"storage":  s.StorageSummary(),
		})

	case method == http.MethodPost && cleanPath == MgmtBase+"/history/clear":
		if err := s.ClearRequests(); err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "history_clear_failed",
				Message:    err.Error(),
				HTTPStatus: http.StatusInternalServerError,
			}
		}
		return jsonManagementResult(http.StatusOK, map[string]any{
			"ok":      true,
			"storage": s.StorageSummary(),
		})

	case method == http.MethodGet && cleanPath == MgmtBase+"/guard/status":
		probe := query.Get("probe") == "1" || strings.EqualFold(query.Get("probe"), "true")
		return jsonManagementResult(http.StatusOK, s.GuardStatus(ctx, probe))

	case method == http.MethodPost && cleanPath == MgmtBase+"/guard/download":
		status, err := s.StartGuardDownload()
		if err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "guard_download_failed",
				Message:    err.Error(),
				HTTPStatus: http.StatusBadRequest,
			}
		}
		return jsonManagementResult(http.StatusAccepted, status)

	case method == http.MethodPost && cleanPath == MgmtBase+"/guard/health":
		var payload struct {
			Endpoint string `json:"endpoint"`
		}
		if strings.TrimSpace(string(body)) != "" {
			if err := json.Unmarshal(body, &payload); err != nil {
				return ManagementResult{}, &ManagementError{
					Code:       "invalid_request",
					Message:    err.Error(),
					HTTPStatus: http.StatusBadRequest,
				}
			}
		}
		return jsonManagementResult(http.StatusOK, s.GuardHealth(ctx, payload.Endpoint))

	case method == http.MethodPost && cleanPath == MgmtBase+"/rules/sync":
		res, err := s.SyncGitleaksRules(ctx, "")
		if err != nil {
			return ManagementResult{}, &ManagementError{
				Code:       "rules_sync_failed",
				Message:    err.Error(),
				HTTPStatus: http.StatusBadGateway,
			}
		}
		return jsonManagementResult(http.StatusOK, res)

	case method == http.MethodPost && cleanPath == MgmtBase+"/stats/reset":
		s.ResetStats()
		return jsonManagementResult(http.StatusOK, map[string]any{
			"ok":      true,
			"storage": s.StorageSummary(),
		})

	case method == http.MethodPost && cleanPath == MgmtBase+"/vault/clear":
		s.ClearVault()
		return jsonManagementResult(http.StatusOK, map[string]any{
			"ok":            true,
			"vault_entries": s.VaultEntries(),
		})

	default:
		return ManagementResult{}, &ManagementError{
			Code:       "route_not_found",
			Message:    "unknown management path",
			HTTPStatus: http.StatusNotFound,
		}
	}
}

func parsePositiveInt(raw string, fallback, maxVal int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || v <= 0 {
		return fallback
	}
	return min(v, maxVal)
}

func isPluginResourcePanelPath(cleanPath string) bool {
	return strings.HasPrefix(cleanPath, "/v0/resource/plugins/") && strings.HasSuffix(cleanPath, PanelResourcePath)
}

func jsonManagementResult(status int, payload any) (ManagementResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return ManagementResult{}, &ManagementError{
			Code:       "internal_error",
			Message:    err.Error(),
			HTTPStatus: http.StatusInternalServerError,
		}
	}
	return ManagementResult{
		StatusCode: status,
		Headers: map[string][]string{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: body,
	}, nil
}
