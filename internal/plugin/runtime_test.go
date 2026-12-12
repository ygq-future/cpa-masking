package plugin_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"cpa-plugin-masking/internal/masking"
	"cpa-plugin-masking/internal/plugin"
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

	// 2. Register plugin.
	regEnv := callRPC(t, rt, "plugin.register", map[string]any{
		"config_yaml": []byte("redact_secrets: true\naction: mask\n"),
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
		"management_api",
	} {
		if !reg.Capabilities[capKey] {
			t.Fatalf("expected capability %s=true, got %+v", capKey, reg.Capabilities)
		}
	}

	// 3. management.register exposes /panel and management routes.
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
	if len(regRoutes.Routes) < 6 {
		t.Fatalf("expected management routes registered, got %d", len(regRoutes.Routes))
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

	// 5. Request + response interception round-trip through RPC.
	secret := "ghp_9xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2M"
	reqJSON := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"token ` + secret + `"}]}`)
	reqEnv := callRPC(t, rt, "request.intercept_before", masking.RequestInterceptRequest{
		RequestID:    "rpc-1",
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

	// 6. Invalid plugin.reconfigure rejects error and keeps existing config active.
	badReconf := callRPC(t, rt, "plugin.reconfigure", map[string]any{
		"config_yaml": []byte("gitleaks_toml: missing-file.toml\n"),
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

	// 6b. Valid reconfigure must re-advertise metadata and capabilities to the host.
	reconf := callRPC(t, rt, "plugin.reconfigure", map[string]any{
		"config_yaml": []byte("redact_secrets: true\naction: mask\n"),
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
