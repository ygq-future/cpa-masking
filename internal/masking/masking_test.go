package masking

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaskAndRestoreRoundTrip(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactSecrets = true
	cfg.RedactPersonal = true
	cfg.RedactWords = []string{"Nightjar"}
	cfg.Allowlist = []string{"team@example.com"}

	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	reqBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"Deploy Nightjar with OPENAI_API_KEY=sk-proj-8fK2mQx7Lp4Rt9Vw3Yz6Ab1Cd and mail li.wei@acme-corp.cn or team@example.com, call 13800138000."}]}`
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID:    "req-1",
		SourceFormat: "openai",
		Model:        "gpt-4o",
		Body:         []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if len(res.Body) == 0 {
		t.Fatal("expected modified request body")
	}

	maskedJSON := string(res.Body)
	for _, secret := range []string{"Nightjar", "sk-proj-8fK2mQx7Lp4Rt9Vw3Yz6Ab1Cd", "li.wei@acme-corp.cn", "13800138000"} {
		if strings.Contains(maskedJSON, secret) {
			t.Errorf("secret %q leaked into masked request: %s", secret, maskedJSON)
		}
	}
	if !strings.Contains(maskedJSON, "team@example.com") {
		t.Errorf("allowlisted email should not be masked: %s", maskedJSON)
	}

	res2, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID:    "req-1",
		SourceFormat: "openai",
		Model:        "gpt-4o",
		Body:         res.Body,
	}, false)
	if err != nil {
		t.Fatalf("second InterceptRequest error: %v", err)
	}
	if len(res2.Body) != 0 {
		t.Errorf("expected idempotent no-op on already-masked body, got: %s", string(res2.Body))
	}

	var parsed map[string]any
	if err := json.Unmarshal(res.Body, &parsed); err != nil {
		t.Fatalf("unmarshal masked req: %v", err)
	}
	maskedContent := parsed["messages"].([]any)[0].(map[string]any)["content"].(string)

	respBody, err := json.Marshal(map[string]any{
		"choices": []map[string]any{
			{"message": map[string]any{"role": "assistant", "content": "Done: " + maskedContent}},
		},
	})
	if err != nil {
		t.Fatalf("marshal resp: %v", err)
	}
	respRes, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "req-1",
		Body:      respBody,
	})
	if err != nil {
		t.Fatalf("InterceptResponse error: %v", err)
	}
	restored := string(respRes.Body)
	for _, secret := range []string{"Nightjar", "sk-proj-8fK2mQx7Lp4Rt9Vw3Yz6Ab1Cd", "li.wei@acme-corp.cn", "13800138000"} {
		if !strings.Contains(restored, secret) {
			t.Errorf("expected secret %q to be restored in response: %s", secret, restored)
		}
	}
}

func TestStreamChunkCrossBoundaryRestore(t *testing.T) {
	cfg := DefaultConfig()
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	secret := "sk-proj-8fK2mQx7Lp4Rt9Vw3Yz6Ab1Cd"
	ph := svc.vault.Mask("API_KEY", secret)
	part1 := ph[:10]
	part2 := ph[10:]

	chunk1 := []byte(`data: {"choices":[{"delta":{"content":"Key is ` + part1 + `"}}]}` + "\n\n")
	chunk2 := []byte(`data: {"choices":[{"delta":{"content":"` + part2 + `!"}}]}` + "\n\n")

	r1, err := svc.InterceptStreamChunk(context.Background(), StreamChunkInterceptRequest{
		RequestID:  "stream-1",
		ChunkIndex: 0,
		Body:       chunk1,
	})
	if err != nil {
		t.Fatalf("chunk1 error: %v", err)
	}
	if strings.Contains(string(r1.Body), "{{") {
		t.Errorf("chunk1 should hold partial placeholder, got: %s", string(r1.Body))
	}

	r2, err := svc.InterceptStreamChunk(context.Background(), StreamChunkInterceptRequest{
		RequestID:  "stream-1",
		ChunkIndex: 1,
		Body:       chunk2,
	})
	if err != nil {
		t.Fatalf("chunk2 error: %v", err)
	}
	if !strings.Contains(string(r2.Body), secret+"!") {
		t.Errorf("chunk2 should restore full secret, got: %s", string(r2.Body))
	}

	svc.HandleRequestComplete(RequestCompletion{RequestID: "stream-1"})
}

func TestAstrLinkGuardUnicodeOffsetsAndHealth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "ok",
				"model":   "QuantumNous/astrlink-guard",
				"variant": "int8",
			})
			return
		}
		var req guardDetectRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(guardDetectResponse{
			OffsetUnit: "rune",
			Spans: []guardSpan{
				{Start: 3, End: 5, Label: "private_person", Score: 0.95},
			},
		})
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.AstrLinkGuard = AstrLinkGuardConfig{
		Enabled:   true,
		Endpoint:  srv.URL + "/detect",
		Threshold: 0.8,
		TimeoutMs: 2000,
		FailOpen:  false,
	}

	health := CheckGuardHealth(context.Background(), cfg.AstrLinkGuard)
	if !health.Reachable || health.Variant != "int8" {
		t.Fatalf("expected reachable guard health, got: %+v", health)
	}

	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	reqBody := `{"model":"claude-sonnet-4","messages":[{"role":"user","content":"请联系张三处理"}]}`
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "guard-1",
		Body:      []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if strings.Contains(string(res.Body), "张三") {
		t.Fatalf("expected 张三 to be masked by astrlink_guard, got: %s", string(res.Body))
	}
	if !strings.Contains(string(res.Body), "{{PERSON_") {
		t.Fatalf("expected {{PERSON_...}} placeholder, got: %s", string(res.Body))
	}

	respRes, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "guard-1",
		Body:      res.Body,
	})
	if err != nil {
		t.Fatalf("InterceptResponse error: %v", err)
	}
	if !strings.Contains(string(respRes.Body), "请联系张三处理") {
		t.Fatalf("expected original Chinese text restored, got: %s", string(respRes.Body))
	}
}

func TestBlockActionDoesNotLeakSecret(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Action = ActionBlock
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	secret := "ghp_1234567890abcdefghijklmnopqrstuvwx99"
	reqBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"token: ` + secret + `"}]}`
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "block-1",
		Body:      []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if !res.Terminate || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected Terminate=true and 400, got Terminate=%v Status=%d", res.Terminate, res.StatusCode)
	}
	if strings.Contains(string(res.ResponseBody), secret) {
		t.Fatalf("block response must not leak raw secret: %s", string(res.ResponseBody))
	}
}

func TestSkipThinkingBlocks(t *testing.T) {
	cfg := DefaultConfig()
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	secret := "ghp_1234567890abcdefghijklmnopqrstuvwx99"
	reqBody := `{"model":"claude-sonnet-4","messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"` + secret + `"},{"type":"text","text":"safe"}]}]}`
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "think-1",
		Body:      []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if len(res.Body) != 0 {
		t.Errorf("thinking block should be untouched, got modified body: %s", string(res.Body))
	}
}

func TestEmbeddedGitleaksRulesLoaded(t *testing.T) {
	eng, src, err := LoadGitleaksEngine("", "")
	if err != nil {
		t.Fatalf("LoadGitleaksEngine failed: %v", err)
	}
	if src != "embedded" {
		t.Fatalf("expected embedded source, got %q", src)
	}
	if eng.RuleCount() <= 200 {
		t.Fatalf("expected > 200 official Gitleaks rules, got %d", eng.RuleCount())
	}
}

func TestGitleaksRuleCoverage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactSecrets = true
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	awsKey := "AKIAQ7X5M2K4P5R3T6V6"
	ghPat := "ghp_9xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2M"
	anthropicKey := "sk-ant-api03-" + strings.Repeat("aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xY", 3)[:93] + "AA"
	dbSecret := "X9kL2mQ8pR4vW7yZ1bN5"
	lowEntropyVal := "aaaaaaaaaaaa"
	pemKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2MnP3qR5sT7uV9w\n-----END RSA PRIVATE KEY-----"
	jwtToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	pgPass := "S3cur3P@ss99!"

	prompt := strings.Join([]string{
		"AWS=" + awsKey,
		"GH=" + ghPat,
		"ANTHROPIC=" + anthropicKey,
		"DB_PASSWORD=" + dbSecret,
		"DUMMY_PASSWORD=" + lowEntropyVal,
		pemKey,
		"AUTH=" + jwtToken,
		"postgres://admin:" + pgPass + "@db.internal:5432/app",
	}, "\n")

	reqBody, err := json.Marshal(map[string]any{
		"model": "gpt-4o",
		"messages": []map[string]any{
			{"role": "user", "content": prompt},
		},
	})
	if err != nil {
		t.Fatalf("marshal req: %v", err)
	}

	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "gl-1",
		Body:      reqBody,
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if len(res.Body) == 0 {
		t.Fatal("expected modified request body")
	}

	var maskedReq map[string]any
	if err := json.Unmarshal(res.Body, &maskedReq); err != nil {
		t.Fatalf("unmarshal masked req: %v", err)
	}
	maskedText := maskedReq["messages"].([]any)[0].(map[string]any)["content"].(string)

	for _, sec := range []string{awsKey, ghPat, anthropicKey, dbSecret, pemKey, jwtToken, pgPass} {
		if strings.Contains(maskedText, sec) {
			t.Errorf("secret %q leaked in masked output:\n%s", sec, maskedText)
		}
	}

	for _, preserved := range []string{"AWS={{", "GH={{", "ANTHROPIC={{", "DB_PASSWORD={{", "DUMMY_PASSWORD=" + lowEntropyVal, "postgres://admin:{{", "@db.internal:5432/app"} {
		if !strings.Contains(maskedText, preserved) {
			t.Errorf("expected %q to be preserved in masked text:\n%s", preserved, maskedText)
		}
	}

	respBody, err := json.Marshal(map[string]any{
		"choices": []map[string]any{
			{"message": map[string]any{"role": "assistant", "content": maskedText}},
		},
	})
	if err != nil {
		t.Fatalf("marshal resp: %v", err)
	}
	respRes, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "gl-1",
		Body:      respBody,
	})
	if err != nil {
		t.Fatalf("InterceptResponse error: %v", err)
	}
	var restoredResp map[string]any
	if err := json.Unmarshal(respRes.Body, &restoredResp); err != nil {
		t.Fatalf("unmarshal restored resp: %v", err)
	}
	restoredText := restoredResp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"].(string)
	if restoredText != prompt {
		t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", restoredText, prompt)
	}
}

func TestCustomGitleaksTOMLAndInvalidConfigRejection(t *testing.T) {
	dir := t.TempDir()
	customTOML := `
title = "custom rules"
[[rules]]
id = "acme-token"
regex = '''\bacme_tok_[A-Za-z0-9]{16}\b'''
keywords = ["acme_tok_"]
`
	tomlPath := filepath.Join(dir, "custom.toml")
	if err := os.WriteFile(tomlPath, []byte(customTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.GitleaksTOML = "custom.toml"
	svc, err := NewService(cfg, dir, nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	reqBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"use acme_tok_9K2mQx7Lp4Rt8Vw3"}]}`
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "custom-1",
		Body:      []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest error: %v", err)
	}
	if strings.Contains(string(res.Body), "acme_tok_9K2mQx7Lp4Rt8Vw3") {
		t.Fatalf("expected custom rule to mask token, got: %s", string(res.Body))
	}

	badCfg := DefaultConfig()
	badCfg.GitleaksTOML = "does-not-exist.toml"
	if err := svc.Reconfigure(badCfg, dir); err == nil {
		t.Fatal("expected error when reconfiguring with missing gitleaks_toml")
	}

	resAfterFail, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "custom-2",
		Body:      []byte(reqBody),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest after failed reconfigure error: %v", err)
	}
	if strings.Contains(string(resAfterFail.Body), "acme_tok_9K2mQx7Lp4Rt8Vw3") {
		t.Fatalf("expected previous custom rule to remain active after failed Reconfigure, got: %s", string(resAfterFail.Body))
	}
}

func TestManagementEndpointsAndIsolatedPreview(t *testing.T) {
	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	// 1. Panel HTML
	panelRes, err := svc.HandleManagement(context.Background(), http.MethodGet, "/v0/resource/plugins/cpa-masking/panel", url.Values{}, nil, "0.1.0")
	if err != nil {
		t.Fatalf("panel GET failed: %v", err)
	}
	if panelRes.StatusCode != http.StatusOK || !strings.Contains(string(panelRes.Body), "decodeCPASecureAuth") {
		t.Fatalf("unexpected panel response: status=%d len=%d", panelRes.StatusCode, len(panelRes.Body))
	}

	// 2. Preview does not pollute live vault or stats
	previewBody, err := json.Marshal(map[string]any{
		"text": "token ghp_9xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2M",
	})
	if err != nil {
		t.Fatal(err)
	}
	prevRes, err := svc.HandleManagement(context.Background(), http.MethodPost, MgmtBase+"/preview", url.Values{}, previewBody, "0.1.0")
	if err != nil {
		t.Fatalf("preview POST failed: %v", err)
	}
	var prev PreviewResult
	if err := json.Unmarshal(prevRes.Body, &prev); err != nil {
		t.Fatalf("unmarshal preview: %v", err)
	}
	if strings.Contains(prev.Masked, "ghp_") || !strings.Contains(prev.Restored, "ghp_9xK2mQp7Lz4Rt8Vw3Yz6Ab1Cd5Ef7Gh9Jk2M") {
		t.Fatalf("unexpected preview output: %+v", prev)
	}
	if svc.VaultEntries() != 0 {
		t.Fatalf("preview must not pollute live vault, got %d entries", svc.VaultEntries())
	}

	// 3. PUT /settings persists false booleans and updates dashboard
	nextCfg := DefaultConfig()
	nextCfg.RedactPersonal = true
	nextCfg.RedactWords = []string{"ProjectX"}
	cfgBytes, err := json.Marshal(nextCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.HandleManagement(context.Background(), http.MethodPut, MgmtBase+"/settings", url.Values{}, cfgBytes, "0.1.0"); err != nil {
		t.Fatalf("PUT settings failed: %v", err)
	}

	dashRes, err := svc.HandleManagement(context.Background(), http.MethodGet, MgmtBase+"/dashboard", url.Values{}, nil, "0.1.0")
	if err != nil {
		t.Fatalf("GET dashboard failed: %v", err)
	}
	var dash DashboardResponse
	if err := json.Unmarshal(dashRes.Body, &dash); err != nil {
		t.Fatalf("unmarshal dashboard: %v", err)
	}
	if !dash.Config.RedactPersonal || len(dash.Config.RedactWords) != 1 || dash.Config.RedactWords[0] != "ProjectX" {
		t.Fatalf("unexpected persisted config in dashboard: %+v", dash.Config)
	}

	// 4. Stats reset and vault clear
	svc.vault.Mask("API_KEY", "sk-test-1234567890")
	if svc.VaultEntries() != 1 {
		t.Fatalf("expected 1 vault entry, got %d", svc.VaultEntries())
	}
	if _, err := svc.HandleManagement(context.Background(), http.MethodPost, MgmtBase+"/vault/clear", url.Values{}, nil, "0.1.0"); err != nil {
		t.Fatalf("vault clear failed: %v", err)
	}
	if svc.VaultEntries() != 0 {
		t.Fatalf("expected 0 vault entries after clear, got %d", svc.VaultEntries())
	}
}

func TestDefaultConfigAndNonNilSlices(t *testing.T) {
	def := DefaultConfig()
	if !def.RedactPersonal {
		t.Fatal("expected DefaultConfig().RedactPersonal to be true")
	}
	if !def.AstrLinkGuard.FailOpen {
		t.Fatal("expected DefaultConfig().AstrLinkGuard.FailOpen to be true")
	}
	if ConfigFields() != nil {
		t.Fatal("expected ConfigFields() to be nil")
	}

	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	raw, err := json.Marshal(svc.Config())
	if err != nil {
		t.Fatalf("marshal config failed: %v", err)
	}
	if strings.Contains(string(raw), ":null") {
		t.Fatalf("expected all slices in Service.Config() to serialize as [], not null: %s", string(raw))
	}
}

func TestChineseIDCardAndPhoneDetection(t *testing.T) {
	cfg := DefaultConfig()
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	prev, err := svc.Preview(context.Background(), "身份证430482200105190413号，另一个11010519491231002X，手机+8613800138000，订单order_id=13800138000", nil)
	if err != nil {
		t.Fatalf("Preview failed: %v", err)
	}
	for _, secret := range []string{"430482200105190413", "11010519491231002X", "+8613800138000"} {
		if strings.Contains(prev.Masked, secret) {
			t.Errorf("expected %q to be masked, got: %s", secret, prev.Masked)
		}
		if !strings.Contains(prev.Restored, secret) {
			t.Errorf("expected %q to be restored, got: %s", secret, prev.Restored)
		}
	}
	if !strings.Contains(prev.Masked, "{{ID_CARD_") {
		t.Errorf("expected {{ID_CARD_...}} placeholder, got: %s", prev.Masked)
	}
	if !strings.Contains(prev.Masked, "order_id=13800138000") {
		t.Errorf("expected order_id phone false-positive guard to preserve order_id=13800138000, got: %s", prev.Masked)
	}

	badPrev, err := svc.Preview(context.Background(), "invalidDate=430482200102300413 invalidProv=990482200105190413", nil)
	if err != nil {
		t.Fatalf("Preview bad IDs failed: %v", err)
	}
	if len(badPrev.Detections) != 0 {
		t.Fatalf("expected invalid date/province IDs not to trigger detections, got: %+v", badPrev.Detections)
	}
}

func TestCustomRulePrefixSpecialChars(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactSecrets = true
	cfg.RedactPersonal = true
	cfg.CustomRules = []CustomRule{
		{Name: "owner", Type: "CUSTOM_KEY", Prefix: "Sheep"},
	}

	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	curlCmd := "curl -X POST \\\n" +
		"  -H 'Authorization: Bearer Sheep@xbddd!' \\\n" +
		"  -F 'file=@./vertexapi.json' \\\n" +
		"  -F 'location=global' \\\n" +
		"  http://127.0.0.1:38317/v0/management/vertex/import\n" +
		"bare=Sheep token2=Sheep#123+abc="

	reqBody, err := json.Marshal(map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]any{{"role": "user", "content": curlCmd}},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "custom-prefix-1",
		Body:      reqBody,
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest failed: %v", err)
	}
	if len(res.Body) == 0 {
		t.Fatal("expected modified body")
	}

	var maskedReq map[string]any
	if err := json.Unmarshal(res.Body, &maskedReq); err != nil {
		t.Fatal(err)
	}
	maskedContent := maskedReq["messages"].([]any)[0].(map[string]any)["content"].(string)

	if strings.Contains(maskedContent, "Sheep") || strings.Contains(maskedContent, "xbddd!") {
		t.Fatalf("expected entire Sheep@xbddd! token to be masked, got:\n%s", maskedContent)
	}
	if !strings.Contains(maskedContent, "{{CUSTOM_KEY_") {
		t.Fatalf("expected {{CUSTOM_KEY_...}} placeholder, got:\n%s", maskedContent)
	}
	if !strings.Contains(maskedContent, "file=@./vertexapi.json") {
		t.Fatalf("expected file=@./vertexapi.json to remain untouched, got:\n%s", maskedContent)
	}

	respBody, err := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": maskedContent}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	respRes, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "custom-prefix-1",
		Body:      respBody,
	})
	if err != nil {
		t.Fatalf("InterceptResponse failed: %v", err)
	}
	var restoredResp map[string]any
	if err := json.Unmarshal(respRes.Body, &restoredResp); err != nil {
		t.Fatal(err)
	}
	restoredContent := restoredResp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"].(string)
	if restoredContent != curlCmd {
		t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", restoredContent, curlCmd)
	}
}

func TestPersistentStorageAndDeduplicatedHistory(t *testing.T) {
	dataDir := t.TempDir()
	svc, err := NewServiceWithDataDir(DefaultConfig(), "", dataDir, nil)
	if err != nil {
		t.Fatalf("NewServiceWithDataDir failed: %v", err)
	}

	var firstMasked []byte
	for i := range 5 {
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"call 13800138000 and 13800138000"}]}`)
		res, iErr := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
			RequestID:    "hist-req-" + string(rune('a'+i)),
			SourceFormat: "openai",
			Model:        "gpt-4o",
			Body:         body,
		}, true)
		if iErr != nil {
			t.Fatalf("InterceptRequest failed: %v", iErr)
		}
		if i == 0 {
			firstMasked = res.Body
		}
	}
	svc.Close()

	entries, total := svc.History(100, "")
	if total != 1 || len(entries) != 1 {
		t.Fatalf("expected 1 deduplicated history entry, got total=%d entries=%+v", total, entries)
	}
	if entries[0].Original != "13800138000" || entries[0].Count != 10 || !strings.HasPrefix(entries[0].Placeholder, "{{PHONE_") {
		t.Fatalf("unexpected deduplicated entry: %+v", entries[0])
	}

	for _, name := range []string{ConfigFileName, HistoryFileName, StatsFileName} {
		raw, readErr := os.ReadFile(filepath.Join(dataDir, name))
		if readErr != nil {
			t.Fatalf("expected %s on disk: %v", name, readErr)
		}
		if strings.Contains(string(raw), "\n") {
			t.Fatalf("expected %s to be compact JSON without newlines, got: %s", name, string(raw))
		}
	}

	// Simulate plugin restart loading from dataDir.
	reloadedCfg, _, exists, loadErr := LoadConfigFile(ConfigFilePath(dataDir))
	if loadErr != nil || !exists {
		t.Fatalf("LoadConfigFile failed: exists=%v err=%v", exists, loadErr)
	}
	svc2, err := NewServiceWithDataDir(reloadedCfg, "", dataDir, nil)
	if err != nil {
		t.Fatalf("restarted NewServiceWithDataDir failed: %v", err)
	}
	defer svc2.Close()

	if svc2.StatsSnapshot().MaskedValues != 10 {
		t.Fatalf("expected persisted MaskedValues=10, got %d", svc2.StatsSnapshot().MaskedValues)
	}

	// Restarted service must still restore pre-restart placeholders via seeded vault!
	respRes, err := svc2.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind:      "execution",
		RequestID: "after-restart",
		Body:      firstMasked,
	})
	if err != nil {
		t.Fatalf("InterceptResponse after restart failed: %v", err)
	}
	if !strings.Contains(string(respRes.Body), "13800138000") {
		t.Fatalf("expected restarted service to restore pre-restart placeholder, got: %s", string(respRes.Body))
	}

	// Clear history removes entries on disk too.
	if err := svc2.ClearHistory(); err != nil {
		t.Fatalf("ClearHistory failed: %v", err)
	}
	if _, afterClear := svc2.History(100, ""); afterClear != 0 {
		t.Fatalf("expected 0 history entries after clear, got %d", afterClear)
	}
}

func TestHistorySizeCapPruning(t *testing.T) {
	histPath := filepath.Join(t.TempDir(), HistoryFileName)
	const maxBytes = 1024
	store, err := NewHistoryStore(histPath, maxBytes)
	if err != nil {
		t.Fatalf("NewHistoryStore failed: %v", err)
	}

	for i := range 30 {
		orig := "secret_value_" + strings.Repeat("x", 40) + "_" + string(rune('A'+i))
		ph := "{{SECRET_" + strings.Repeat("a", 7) + string(rune('a'+(i%26))) + "}}"
		if err := store.Record([]HistoryRecordInput{{
			Original:    orig,
			Placeholder: ph,
			Label:       "SECRET",
			Source:      "test",
			Action:      "mask",
		}}); err != nil {
			t.Fatalf("Record %d failed: %v", i, err)
		}
	}

	raw, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("read history file failed: %v", err)
	}
	if len(raw) > maxBytes {
		t.Fatalf("expected history.json <= %d bytes, got %d bytes", maxBytes, len(raw))
	}
	_, total := store.Entries(100, "")
	if total == 0 || total >= 30 {
		t.Fatalf("expected partial trimming to keep newest entries under %d bytes, got total=%d", maxBytes, total)
	}
}

func TestGuardManagerDownloadAutoLifecycleAndFailOpen(t *testing.T) {
	modelFiles := map[string]string{
		"config.json":          `{"id2label":{"0":"O","1":"B-private_person","2":"I-private_person"}}`,
		"labels.json":          `{"0":"O","1":"B-private_person","2":"I-private_person"}`,
		"model_int8.onnx":      "fake-onnx-header",
		"model_int8.onnx_data": "fake-onnx-weights",
		"tokenizer.json":       `{"version":"1.0"}`,
	}

	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if content, ok := modelFiles[name]; ok {
			_, _ = w.Write([]byte(content))
			return
		}
		http.NotFound(w, r)
	}))
	defer dlSrv.Close()

	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "ok",
				"model":   "QuantumNous/astrlink-guard",
				"variant": "int8",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(guardDetectResponse{
			OffsetUnit: "rune",
			Spans:      []guardSpan{{Start: 0, End: 2, Label: "private_person", Score: 0.96}},
		})
	}))
	defer workerSrv.Close()

	modelsRoot := filepath.Join(t.TempDir(), "models", "astrlink-guard")
	mgr := NewGuardManager(modelsRoot, nil)
	defer mgr.Close()
	mgr.baseURLs = []string{dlSrv.URL}
	mgr.ensureRuntimeFn = func(context.Context) (string, error) {
		return "python3-test", nil
	}
	mgr.startWorkerFn = func(ctx context.Context, _ string) (string, func() error, error) {
		return workerSrv.URL + "/detect", func() error {
			<-ctx.Done()
			return nil
		}, nil
	}

	mgr.StartDownload()
	var st GuardStatus
	for range 200 {
		st = mgr.Status(context.Background(), false)
		if st.DownloadState == "completed" {
			break
		}
		if st.DownloadState == "error" {
			t.Fatalf("unexpected download error: %s", st.Error)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !st.ModelInstalled || st.DownloadState != "completed" {
		t.Fatalf("expected installed model after download, got: %+v", st)
	}

	mgr.SyncEnabled(true)
	for range 200 {
		st = mgr.Status(context.Background(), true)
		if st.WorkerState == "running" && st.Reachable {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.WorkerState != "running" || !st.Reachable || mgr.LiveEndpoint() == "" {
		t.Fatalf("expected running reachable worker after SyncEnabled(true), got: %+v", st)
	}

	mgr.SyncEnabled(false)
	st = mgr.Status(context.Background(), false)
	if st.WorkerState != "stopped" || mgr.LiveEndpoint() != "" {
		t.Fatalf("expected stopped worker after SyncEnabled(false), got: %+v", st)
	}

	if err := mgr.DeleteModel(); err != nil {
		t.Fatalf("DeleteModel failed: %v", err)
	}
	if installed, _ := mgr.IsModelInstalled(); installed {
		t.Fatal("expected model to be removed after DeleteModel")
	}

	// Verify Fail-Open when guard is enabled but unreachable.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedSrv.URL + "/detect"
	closedSrv.Close()

	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	cfg.AstrLinkGuard.Endpoint = closedURL
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "failopen-1",
		Body:      []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"call 13800138000"}]}`),
	}, true)
	if err != nil {
		t.Fatalf("expected fail-open request not to error when guard unreachable, got: %v", err)
	}
	if res.Terminate || strings.Contains(string(res.Body), "13800138000") {
		t.Fatalf("expected fail-open to continue rule masking without termination, got: %+v body=%s", res, string(res.Body))
	}
}
