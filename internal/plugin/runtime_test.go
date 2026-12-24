package plugin_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cpa-masking/internal/masking"
	"cpa-masking/internal/plugin"
)

type rpcEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code       string `json:"code"`
		Message    string `json:"message"`
		HTTPStatus int    `json:"http_status"`
	} `json:"error"`
}

func callRPC(t *testing.T, rt *plugin.Runtime, method string, req any) rpcEnvelope {
	t.Helper()
	var payload []byte
	if req != nil {
		b, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal %s request: %v", method, err)
		}
		payload = b
	}
	raw := rt.Handle(method, payload)
	var env rpcEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal %s response: %v\nraw: %s", method, err, string(raw))
	}
	return env
}

func TestRuntimeLifecycleAndManagementRPC(t *testing.T) {
	dataDir := filepath.ToSlash(t.TempDir())
	var logs []string
	rt := plugin.NewWithHost(func(method string, raw []byte) ([]byte, error) {
		if method == "host.log" {
			logs = append(logs, string(raw))
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	})

	// 1. Calls before plugin.register must fail with not_registered.
	preReg := callRPC(t, rt, "management.register", map[string]any{"BasePath": "/v0/management"})
	if preReg.OK || preReg.Error == nil || preReg.Error.Code != "not_registered" {
		t.Fatalf("expected not_registered before register, got: %+v", preReg)
	}

	// 2. Register plugin with isolated data_dir.
	regEnv := callRPC(t, rt, "plugin.register", map[string]any{
		"config_yaml": []byte("data_dir: " + dataDir + "\nredact_secrets: true\naction: mask\n"),
	})
	if !regEnv.OK {
		t.Fatalf("plugin.register failed: %+v", regEnv.Error)
	}
	var reg struct {
		SchemaVersion uint32          `json:"schema_version"`
		Capabilities  map[string]bool `json:"capabilities"`
	}
	if err := json.Unmarshal(regEnv.Result, &reg); err != nil {
		t.Fatalf("unmarshal register result: %v", err)
	}
	if reg.SchemaVersion != plugin.SchemaVersion {
		t.Fatalf("unexpected schema_version %d", reg.SchemaVersion)
	}
	for _, capKey := range []string{
		"request_interceptor",
		"request_lifecycle_plugin",
		"response_interceptor",
		"response_stream_interceptor",
		"usage_plugin",
		"management_api",
	} {
		if !reg.Capabilities[capKey] {
			t.Fatalf("expected capability %s=true, got %+v", capKey, reg.Capabilities)
		}
	}

	// 3. management.register exposes /panel and all management routes.
	mgmtReg := callRPC(t, rt, "management.register", map[string]any{"BasePath": "/v0/management"})
	if !mgmtReg.OK {
		t.Fatalf("management.register failed: %+v", mgmtReg.Error)
	}
	var regRoutes struct {
		Routes []struct {
			Method string `json:"Method"`
			Path   string `json:"Path"`
		} `json:"routes"`
		Resources []struct {
			Path string `json:"Path"`
			Menu string `json:"Menu"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(mgmtReg.Result, &regRoutes); err != nil {
		t.Fatalf("unmarshal management.register: %v", err)
	}
	if len(regRoutes.Resources) != 1 || regRoutes.Resources[0].Path != masking.PanelResourcePath {
		t.Fatalf("unexpected management resources: %+v", regRoutes.Resources)
	}
	routes := make(map[string]struct{}, len(regRoutes.Routes))
	for _, route := range regRoutes.Routes {
		routes[route.Method+" "+route.Path] = struct{}{}
	}
	expectedRoutes := []string{
		"GET /v0/management/plugins/cpa-masking/status",
		"GET /v0/management/plugins/cpa-masking/dashboard",
		"GET /v0/management/plugins/cpa-masking/settings",
		"PUT /v0/management/plugins/cpa-masking/settings",
		"POST /v0/management/plugins/cpa-masking/preview",
		"GET /v0/management/plugins/cpa-masking/history",
		"POST /v0/management/plugins/cpa-masking/history/clear",
		"GET /v0/management/plugins/cpa-masking/guard/status",
		"POST /v0/management/plugins/cpa-masking/guard/download",
		"POST /v0/management/plugins/cpa-masking/guard/health",
		"POST /v0/management/plugins/cpa-masking/rules/sync",
		"POST /v0/management/plugins/cpa-masking/stats/reset",
		"POST /v0/management/plugins/cpa-masking/vault/clear",
	}
	for _, route := range expectedRoutes {
		if _, ok := routes[route]; !ok {
			t.Fatalf("missing management route %q in %+v", route, regRoutes.Routes)
		}
	}

	// 4. management.handle serves panel HTML, dashboard, settings, and preview.
	panelEnv := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodGet,
		"Path":   "/v0/resource/plugins/cpa-masking/panel",
	})
	if !panelEnv.OK {
		t.Fatalf("panel handle failed: %+v", panelEnv.Error)
	}
	var mgmtResp struct {
		StatusCode int    `json:"StatusCode"`
		Body       []byte `json:"Body"`
	}
	if err := json.Unmarshal(panelEnv.Result, &mgmtResp); err != nil {
		t.Fatalf("unmarshal panel mgmt response: %v", err)
	}
	if mgmtResp.StatusCode != http.StatusOK || !strings.Contains(string(mgmtResp.Body), "decodeCPASecureAuth") {
		t.Fatalf("unexpected panel HTML status=%d", mgmtResp.StatusCode)
	}

	// 5. Request + response interception round-trip through RPC and populates history.
	secret := "ghp_9xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2M"
	reqJSON := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"token ` + secret + `"}]}`)
	reqEnv := callRPC(t, rt, "request.intercept_before", masking.RequestInterceptRequest{
		RequestID:    "rpc-1",
		TraceID:      "trace-rpc-1",
		SourceFormat: "openai",
		Model:        "gpt-4o",
		Body:         reqJSON,
	})
	if !reqEnv.OK {
		t.Fatalf("request.intercept_before failed: %+v", reqEnv.Error)
	}
	var reqRes masking.RequestInterceptResponse
	if err := json.Unmarshal(reqEnv.Result, &reqRes); err != nil {
		t.Fatalf("unmarshal request intercept response: %v", err)
	}
	if len(reqRes.Body) == 0 || strings.Contains(string(reqRes.Body), secret) {
		t.Fatalf("expected masked request body without secret, got: %s", string(reqRes.Body))
	}

	respEnv := callRPC(t, rt, "response.intercept_after", masking.ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "rpc-1",
		Body:      reqRes.Body,
	})
	if !respEnv.OK {
		t.Fatalf("response.intercept_after failed: %+v", respEnv.Error)
	}
	var respRes masking.ResponseInterceptResponse
	if err := json.Unmarshal(respEnv.Result, &respRes); err != nil {
		t.Fatalf("unmarshal response intercept response: %v", err)
	}
	if !strings.Contains(string(respRes.Body), secret) {
		t.Fatalf("expected secret restored in response, got: %s", string(respRes.Body))
	}

	// 5b. request.complete and usage.handle populate the request record on the dashboard.
	completeEnv := callRPC(t, rt, "request.complete", masking.RequestCompletion{
		RequestID: "rpc-1", TraceID: "trace-rpc-1", Outcome: "succeeded", StatusCode: http.StatusOK, CompletedAt: time.Now(),
	})
	if !completeEnv.OK {
		t.Fatalf("request.complete failed: %+v", completeEnv.Error)
	}
	usageEnv := callRPC(t, rt, "usage.handle", masking.UsageRecord{
		RequestID: "exec-rpc-1",
		TraceID:   "trace-rpc-1",
		Detail:    masking.UsageDetail{InputTokens: 321, OutputTokens: 123, TotalTokens: 444},
	})
	if !usageEnv.OK {
		t.Fatalf("usage.handle failed: %+v", usageEnv.Error)
	}
	histEnv := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodGet,
		"Path":   masking.MgmtBase + "/history",
	})
	if !histEnv.OK {
		t.Fatalf("GET history failed: %+v", histEnv.Error)
	}
	var histMgmt struct {
		StatusCode int    `json:"StatusCode"`
		Body       []byte `json:"Body"`
	}
	if err := json.Unmarshal(histEnv.Result, &histMgmt); err != nil {
		t.Fatalf("unmarshal history mgmt response: %v", err)
	}
	var histPayload struct {
		Requests []masking.RequestRecord `json:"requests"`
		Total    int                     `json:"total"`
	}
	if err := json.Unmarshal(histMgmt.Body, &histPayload); err != nil {
		t.Fatalf("unmarshal history payload: %v", err)
	}
	if histPayload.Total != 1 || len(histPayload.Requests) != 1 || histPayload.Requests[0].RequestID != "rpc-1" || histPayload.Requests[0].InputTokens != 321 {
		t.Fatalf("unexpected history request payload: %+v", histPayload)
	}
	dashEnv := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodGet,
		"Path":   masking.MgmtBase + "/dashboard",
	})
	if !dashEnv.OK {
		t.Fatalf("GET dashboard failed: %+v", dashEnv.Error)
	}
	var dashMgmt struct {
		StatusCode int    `json:"StatusCode"`
		Body       []byte `json:"Body"`
	}
	if err := json.Unmarshal(dashEnv.Result, &dashMgmt); err != nil {
		t.Fatalf("unmarshal dashboard mgmt response: %v", err)
	}
	var dash masking.DashboardResponse
	if err := json.Unmarshal(dashMgmt.Body, &dash); err != nil {
		t.Fatalf("unmarshal dashboard payload: %v", err)
	}
	if len(dash.Stats.Requests) != 1 {
		t.Fatalf("expected 1 request record in dashboard, got %+v", dash.Stats.Requests)
	}
	rec := dash.Stats.Requests[0]
	if rec.RequestID != "rpc-1" || rec.InputTokens != 321 || rec.OutputTokens != 123 || rec.TotalTokens != 444 || !rec.UsageReported {
		t.Fatalf("unexpected request token accounting: %+v", rec)
	}
	if rec.GuardCalled {
		t.Fatalf("expected Guard to be uncalled by default, got %+v", rec)
	}
	if len(rec.Items) != 1 || rec.Items[0].Original != secret || rec.Items[0].Placeholder == "" {
		t.Fatalf("unexpected request masked items: %+v", rec.Items)
	}

	// 6. Invalid config.json rejects reconfigure and keeps existing config active.
	if err := os.WriteFile(masking.ConfigFilePath(dataDir), []byte(`{"config":{"action":"bogus"}}`), 0o600); err != nil {
		t.Fatalf("write invalid config.json: %v", err)
	}
	badReconf := callRPC(t, rt, "plugin.reconfigure", map[string]any{
		"config_yaml": []byte("data_dir: " + dataDir + "\n"),
	})
	if badReconf.OK || badReconf.Error == nil || badReconf.Error.Code != "invalid_config" {
		t.Fatalf("expected invalid_config on bad reconfigure, got: %+v", badReconf)
	}
	stillMasked := callRPC(t, rt, "request.intercept_before", masking.RequestInterceptRequest{
		RequestID:    "rpc-2",
		SourceFormat: "openai",
		Model:        "gpt-4o",
		Body:         reqJSON,
	})
	if !stillMasked.OK {
		t.Fatalf("expected active config to remain working after rejected reconfigure: %+v", stillMasked.Error)
	}

	// 6b. PUT settings persists UI config and data_dir-only reconfigure preserves it.
	uiCfg := masking.DefaultConfig()
	uiCfg.RedactPublicIP = true
	uiCfgBytes, err := json.Marshal(uiCfg)
	if err != nil {
		t.Fatal(err)
	}
	putEnv := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodPut,
		"Path":   masking.MgmtBase + "/settings",
		"Body":   uiCfgBytes,
	})
	if !putEnv.OK {
		t.Fatalf("PUT settings failed: %+v", putEnv.Error)
	}

	reconf := callRPC(t, rt, "plugin.reconfigure", map[string]any{
		"config_yaml": []byte("data_dir: " + dataDir + "\n"),
	})
	if !reconf.OK {
		t.Fatalf("plugin.reconfigure failed: %+v", reconf.Error)
	}
	var reconfReg struct {
		Metadata struct {
			Name    string
			Version string
		}
		Capabilities map[string]bool `json:"capabilities"`
	}
	if err := json.Unmarshal(reconf.Result, &reconfReg); err != nil {
		t.Fatalf("unmarshal reconfigure result: %v", err)
	}
	if reconfReg.Metadata.Name == "" || reconfReg.Metadata.Version == "" {
		t.Fatalf("expected reconfigure to return metadata, got: %+v", reconfReg.Metadata)
	}
	if !reconfReg.Capabilities["management_api"] || !reconfReg.Capabilities["request_interceptor"] {
		t.Fatalf("expected reconfigure to keep capabilities, got: %+v", reconfReg.Capabilities)
	}

	// Verify UI-saved RedactPublicIP survived host reconfigure without business fields.
	settingsEnv := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodGet,
		"Path":   masking.MgmtBase + "/settings",
	})
	if !settingsEnv.OK {
		t.Fatalf("GET settings failed: %+v", settingsEnv.Error)
	}
	var settingsMgmt struct {
		Body []byte `json:"Body"`
	}
	if err := json.Unmarshal(settingsEnv.Result, &settingsMgmt); err != nil {
		t.Fatal(err)
	}
	var settingsBody struct {
		Config masking.Config `json:"config"`
	}
	if err := json.Unmarshal(settingsMgmt.Body, &settingsBody); err != nil {
		t.Fatal(err)
	}
	if !settingsBody.Config.RedactPublicIP {
		t.Fatalf("expected UI-saved RedactPublicIP=true to survive reconfigure, got: %+v", settingsBody.Config)
	}

	// 7. Quiesce rejects subsequent RPCs, then shutdown succeeds cleanly.
	if qEnv := callRPC(t, rt, "plugin.quiesce", map[string]any{}); !qEnv.OK {
		t.Fatalf("plugin.quiesce failed: %+v", qEnv.Error)
	}
	afterQuiesce := callRPC(t, rt, "management.register", map[string]any{"BasePath": "/v0/management"})
	if afterQuiesce.OK || afterQuiesce.Error == nil || afterQuiesce.Error.Code != "plugin_quiesced" {
		t.Fatalf("expected plugin_quiesced after quiesce, got: %+v", afterQuiesce)
	}
	if sEnv := callRPC(t, rt, "plugin.shutdown", map[string]any{}); !sEnv.OK {
		t.Fatalf("plugin.shutdown failed: %+v", sEnv.Error)
	}
	if len(logs) == 0 {
		t.Error("expected host.log callback to receive at least one log message")
	}
}

func readSettingsConfig(t *testing.T, rt *plugin.Runtime) masking.Config {
	t.Helper()
	env := callRPC(t, rt, "management.handle", map[string]any{
		"Method": http.MethodGet,
		"Path":   masking.MgmtBase + "/settings",
	})
	if !env.OK {
		t.Fatalf("GET settings failed: %+v", env.Error)
	}
	var resp struct {
		StatusCode int    `json:"StatusCode"`
		Body       []byte `json:"Body"`
	}
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		t.Fatalf("unmarshal settings response: %v", err)
	}
	var payload struct {
		Config masking.Config `json:"config"`
	}
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		t.Fatalf("unmarshal settings body: %v", err)
	}
	return payload.Config
}

func TestPanelSettingsPersistAcrossRestartAndYAMLIsIgnored(t *testing.T) {
	dataDir := filepath.ToSlash(t.TempDir())
	newRuntime := func() *plugin.Runtime {
		return plugin.NewWithHost(func(string, []byte) ([]byte, error) {
			return []byte(`{"ok":true,"result":{}}`), nil
		})
	}
	register := func(rt *plugin.Runtime, cfgYAML []byte) {
		if env := callRPC(t, rt, "plugin.register", map[string]any{"config_yaml": cfgYAML}); !env.OK {
			t.Fatalf("plugin.register failed: %+v", env.Error)
		}
		if env := callRPC(t, rt, "management.register", map[string]any{"BasePath": "/v0/management"}); !env.OK {
			t.Fatalf("management.register failed: %+v", env.Error)
		}
	}
	hostYAML := []byte("data_dir: " + dataDir + "\nredact_secrets: false\nastrlink_guard:\n  enabled: true\n  threshold: 0.9\n")

	rt1 := newRuntime()
	register(rt1, hostYAML)
	cfg := readSettingsConfig(t, rt1)
	if cfg.AstrLinkGuard.Enabled {
		t.Fatalf("expected host YAML guard fields to be ignored, got: %+v", cfg.AstrLinkGuard)
	}
	if !cfg.RedactSecrets {
		t.Fatalf("expected host YAML behavior fields to be ignored, got: %+v", cfg)
	}

	cfg.AstrLinkGuard.Enabled = false
	cfg.AstrLinkGuard.Threshold = 0.9
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	if env := callRPC(t, rt1, "management.handle", map[string]any{
		"Method": http.MethodPut,
		"Path":   masking.MgmtBase + "/settings",
		"Body":   body,
	}); !env.OK {
		t.Fatalf("PUT settings failed: %+v", env.Error)
	}

	rt2 := newRuntime()
	register(rt2, []byte("data_dir: "+dataDir+"\nastrlink_guard:\n  enabled: false\n  threshold: 0.5\n"))
	got := readSettingsConfig(t, rt2)
	if got.AstrLinkGuard.Enabled || got.AstrLinkGuard.Threshold != 0.9 {
		t.Fatalf("expected config.json to survive restart and ignore host YAML, got: %+v", got.AstrLinkGuard)
	}
}
