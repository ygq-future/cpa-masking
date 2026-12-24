package masking

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMaskAndRestoreRoundTrip(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactSecrets = true
	cfg.RedactPersonal = true
	cfg.RedactWords = []string{"Nightjar"}
	cfg.Allowlist = []string{"team@acme-corp.cn"}

	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	reqBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"Deploy Nightjar with OPENAI_API_KEY=sk-proj-8fK2mQx7Lp4Rt9Vw3Yz6Ab1Cd and mail li.wei@acme-corp.cn or team@acme-corp.cn, call 13800138000."}]}`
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
	if !strings.Contains(maskedJSON, "team@acme-corp.cn") {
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

func TestEmailDoesNotAbsorbFilenameSuffix(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactPersonal = true
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	cases := []struct {
		name     string
		input    string
		rawEmail string
		keep     string
	}{
		{
			name:     "hex id with json extension",
			input:    "attachment: alice@acme-corp.cn-77776fcfbd352900.json",
			rawEmail: "alice@acme-corp.cn",
			keep:     "-77776fcfbd352900.json",
		},
		{
			name:     "pdf extension",
			input:    "attachment: report@acme-corp.cn.pdf",
			rawEmail: "report@acme-corp.cn",
			keep:     ".pdf",
		},
		{
			name:     "hyphenated domain stays intact",
			input:    "contact bob@sub-domain.acme-corp.cn today",
			rawEmail: "bob@sub-domain.acme-corp.cn",
		},
		{
			name:     "plain address",
			input:    "contact alice@acme-corp.cn today",
			rawEmail: "alice@acme-corp.cn",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"model": "gpt-4o",
				"messages": []any{
					map[string]any{"role": "user", "content": tc.input},
				},
			})
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
				RequestID:    "email-" + tc.name,
				SourceFormat: "openai",
				Model:        "gpt-4o",
				Body:         body,
			}, true)
			if err != nil {
				t.Fatalf("InterceptRequest error: %v", err)
			}
			masked := string(res.Body)
			if strings.Contains(masked, tc.rawEmail) {
				t.Errorf("raw email %q leaked into masked body: %s", tc.rawEmail, masked)
			}
			if tc.keep != "" && !strings.Contains(masked, tc.keep) {
				t.Errorf("filename tail %q should stay visible: %s", tc.keep, masked)
			}
		})
	}
}

func TestEmailRuleIgnoresNonAddressMatches(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RedactPersonal = true
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}

	for _, input := range []string{
		"GOROOT=D:/cache/golang.org/toolchain@v0.0.1-go1.24.3.windows-amd64/bin/go",
		"cache/golang.org/toolchain@v0.0.1-go1.26.0.windows-amd64",
		"pkg@1.24.3.windows-amd64",
		"attachment@2x.png",
		"contact alice@host.invalid",
		"contact alice@host.example",
		"contact alice@host.local",
		"contact alice@example.com",
		"contact bob@example.org",
		"contact carol@example.net",
		"contact dave@sub.example.com",
	} {
		body, err := json.Marshal(map[string]any{
			"model": "gpt-4o",
			"messages": []any{
				map[string]any{"role": "user", "content": input},
			},
		})
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
			RequestID:    "version-coordinate",
			SourceFormat: "openai",
			Model:        "gpt-4o",
			Body:         body,
		}, true)
		if err != nil {
			t.Fatalf("InterceptRequest error: %v", err)
		}
		if len(res.Body) != 0 {
			t.Errorf("version coordinate should not be masked: input=%q got=%s", input, res.Body)
		}
	}

	numericDomainBody, err := json.Marshal(map[string]any{
		"model": "gpt-4o",
		"messages": []any{
			map[string]any{"role": "user", "content": "contact alice@163.com"},
		},
	})
	if err != nil {
		t.Fatalf("marshal numeric-domain request: %v", err)
	}
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID:    "numeric-domain-email",
		SourceFormat: "openai",
		Model:        "gpt-4o",
		Body:         numericDomainBody,
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest numeric-domain error: %v", err)
	}
	if len(res.Body) == 0 || strings.Contains(string(res.Body), "alice@163.com") {
		t.Errorf("numeric-domain email should still be masked: %s", res.Body)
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

func TestStreamChunkBareJSONRestore(t *testing.T) {
	cfg := DefaultConfig()
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService error: %v", err)
	}
	defer svc.Close()

	secret := "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	ph := svc.vault.Mask("TOKEN", secret)
	parts := []string{ph[:5], ph[5:]}

	makeChunk := func(field, text string) []byte {
		raw, marshalErr := json.Marshal(map[string]any{
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{field: text}}},
		})
		if marshalErr != nil {
			t.Fatalf("marshal chunk: %v", marshalErr)
		}
		return raw
	}
	deltaText := func(res StreamChunkInterceptResponse, original []byte, field string) string {
		payload := res.Body
		if len(payload) == 0 {
			payload = original
		}
		var parsed map[string]any
		if err := json.Unmarshal(payload, &parsed); err != nil {
			t.Fatalf("unmarshal chunk result: %v", err)
		}
		delta := parsed["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)
		text, _ := delta[field].(string)
		return text
	}

	var content, reasoning strings.Builder
	for i, part := range parts {
		text := part
		if i == 0 {
			text = "token=" + part
		}
		original := makeChunk("content", text)
		res, callErr := svc.InterceptStreamChunk(context.Background(), StreamChunkInterceptRequest{
			RequestID:  "bare-1",
			ChunkIndex: i,
			Body:       original,
		})
		if callErr != nil {
			t.Fatalf("content chunk %d error: %v", i, callErr)
		}
		content.WriteString(deltaText(res, original, "content"))
	}
	if content.String() != "token="+secret {
		t.Fatalf("bare JSON content restore mismatch: got %q", content.String())
	}

	for i, part := range parts {
		text := part
		if i == 0 {
			text = "note=" + part
		}
		original := makeChunk("reasoning_content", text)
		res, callErr := svc.InterceptStreamChunk(context.Background(), StreamChunkInterceptRequest{
			RequestID:  "bare-1",
			ChunkIndex: len(parts) + i,
			Body:       original,
		})
		if callErr != nil {
			t.Fatalf("reasoning chunk %d error: %v", i, callErr)
		}
		reasoning.WriteString(deltaText(res, original, "reasoning_content"))
	}
	if reasoning.String() != "note="+secret {
		t.Fatalf("bare JSON reasoning restore mismatch: got %q", reasoning.String())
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

const testSyncedGitleaksTOML = `title = "synced test"

[[rules]]
id = "unit-test-token"
description = "unit test token"
regex = '''\{\{SECRET_[a-z0-9]{8}\}\}'''
`

func TestSyncedGitleaksRulesPrecedence(t *testing.T) {
	dataDir := t.TempDir()
	path := SyncedGitleaksPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	if err := os.WriteFile(path, []byte(testSyncedGitleaksTOML), 0o600); err != nil {
		t.Fatalf("write synced rules: %v", err)
	}

	eng, src, err := LoadGitleaksEngine("", "", dataDir)
	if err != nil {
		t.Fatalf("LoadGitleaksEngine failed: %v", err)
	}
	if !strings.HasPrefix(src, "synced:") || eng.RuleCount() != 1 {
		t.Fatalf("expected synced rule source with 1 rule, got source=%q count=%d", src, eng.RuleCount())
	}
}

func TestSyncGitleaksRulesHotReload(t *testing.T) {
	valid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(testSyncedGitleaksTOML))
	}))
	defer valid.Close()
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[[rules]]\nid = \"broken\"\nregex = '''([a-z]'''\n"))
	}))
	defer invalid.Close()

	dataDir := t.TempDir()
	svc, err := NewServiceWithDataDir(DefaultConfig(), "", dataDir, nil)
	if err != nil {
		t.Fatalf("NewServiceWithDataDir failed: %v", err)
	}
	defer svc.Close()

	res, err := svc.SyncGitleaksRules(context.Background(), valid.URL)
	if err != nil {
		t.Fatalf("SyncGitleaksRules failed: %v", err)
	}
	if res.RuleCount != 1 || !strings.HasPrefix(res.Source, "synced:") {
		t.Fatalf("unexpected sync result: %+v", res)
	}

	masked, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "sync-hot-reload",
		Body:      []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"token unit-secret-123456"}]}`),
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest failed: %v", err)
	}
	if strings.Contains(string(masked.Body), "unit-secret-123456") {
		t.Fatalf("expected synced rule to mask the token, got: %s", string(masked.Body))
	}

	if _, err := svc.SyncGitleaksRules(context.Background(), invalid.URL); err == nil {
		t.Fatal("expected invalid rules to be rejected")
	}
	raw, err := os.ReadFile(SyncedGitleaksPath(dataDir))
	if err != nil {
		t.Fatalf("read synced rules: %v", err)
	}
	if !strings.Contains(string(raw), "unit-test-token") {
		t.Fatalf("failed sync must keep the previous rules, got: %s", string(raw))
	}
	if count, _ := svc.RuleInfo(); count != 1 {
		t.Fatalf("failed sync must keep the active engine, got %d rules", count)
	}
}

func TestEmbeddedGitleaksRulesLoaded(t *testing.T) {
	eng, src, err := LoadGitleaksEngine("", "", "")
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
	if def.AstrLinkGuard.Enabled {
		t.Fatal("expected DefaultConfig().AstrLinkGuard.Enabled to be false")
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

func TestPersistentStorageAndRequestRecords(t *testing.T) {
	dataDir := t.TempDir()
	svc, err := NewServiceWithDataDir(DefaultConfig(), "", dataDir, nil)
	if err != nil {
		t.Fatalf("NewServiceWithDataDir failed: %v", err)
	}

	var firstMasked []byte
	for i := range 5 {
		reqID := "hist-req-" + string(rune('a'+i))
		traceID := "trace-hist-" + string(rune('a'+i))
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"call 13800138000 and 13800138000"}]}`)
		res, iErr := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
			RequestID:    reqID,
			TraceID:      traceID,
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
		svc.HandleRequestComplete(RequestCompletion{
			RequestID: reqID, TraceID: traceID, Outcome: "succeeded", CompletedAt: time.Now(),
		})
	}

	requests, total := svc.RequestHistory(100, 0, "")
	if total != 5 || len(requests) != 5 {
		t.Fatalf("expected 5 request records in history, got total=%d len=%d", total, len(requests))
	}
	firstPage, firstTotal := svc.RequestHistory(2, 0, "")
	secondPage, secondTotal := svc.RequestHistory(2, 2, "")
	if firstTotal != 5 || secondTotal != 5 || len(firstPage) != 2 || len(secondPage) != 2 || firstPage[0].RequestID == secondPage[0].RequestID {
		t.Fatalf("unexpected paginated history: first=%d/%d second=%d/%d", len(firstPage), firstTotal, len(secondPage), secondTotal)
	}
	if requests[0].RequestID != "hist-req-e" || len(requests[0].Items) != 1 {
		t.Fatalf("unexpected newest request record: %+v", requests[0])
	}
	item := requests[0].Items[0]
	if item.Original != "13800138000" || !strings.HasPrefix(item.Placeholder, "{{PHONE_") {
		t.Fatalf("unexpected request record item: %+v", item)
	}

	rawHistory, err := os.ReadFile(HistoryFilePath(dataDir))
	if err != nil {
		t.Fatalf("read history.json failed: %v", err)
	}
	if strings.Contains(string(rawHistory), "\n") || strings.Contains(string(rawHistory), `"entries"`) {
		t.Fatalf("expected compact request-record history.json, got: %s", string(rawHistory))
	}
	var doc struct {
		SchemaVersion int             `json:"schema_version"`
		Requests      []RequestRecord `json:"requests"`
		Entries       json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(rawHistory, &doc); err != nil {
		t.Fatalf("decode history.json failed: %v", err)
	}
	if doc.SchemaVersion != requestHistorySchemaVersion || len(doc.Requests) != 5 || len(doc.Entries) != 0 {
		t.Fatalf("unexpected history.json document: %+v", doc)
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
	svc.Close()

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
	if len(svc2.StatsSnapshot().Requests) != 5 {
		t.Fatalf("expected persisted request records after restart, got %d", len(svc2.StatsSnapshot().Requests))
	}

	// Restarted service must still restore pre-restart placeholders via request-record mappings.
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

	if err := svc2.ClearRequests(); err != nil {
		t.Fatalf("ClearRequests failed: %v", err)
	}
	if _, afterClear := svc2.RequestHistory(100, 0, ""); afterClear != 0 {
		t.Fatalf("expected 0 request records after clear, got %d", afterClear)
	}
	if len(svc2.StatsSnapshot().Requests) != 0 {
		t.Fatalf("expected snapshot requests cleared, got %d", len(svc2.StatsSnapshot().Requests))
	}
}

func TestRequestStorePagination(t *testing.T) {
	store, err := NewRequestStore("", MaxHistoryFileBytes)
	if err != nil {
		t.Fatalf("NewRequestStore failed: %v", err)
	}
	for i := range 45 {
		rec := RequestRecord{
			Timestamp: time.Now().UTC(), RequestID: fmt.Sprintf("pag-%02d", i),
			Items: []RequestItem{{Original: "secret-" + fmt.Sprintf("%02d", i), Label: "SECRET"}},
		}
		if err := store.Add(rec); err != nil {
			t.Fatalf("Add failed: %v", err)
		}
	}
	page1, total := store.RequestsPage(20, 0, "")
	if total != 45 || len(page1) != 20 || page1[0].RequestID != "pag-44" {
		t.Fatalf("unexpected first page: total=%d len=%d first=%q", total, len(page1), firstRequestID(page1))
	}
	page2, _ := store.RequestsPage(20, 20, "")
	if len(page2) != 20 || page2[0].RequestID != "pag-24" {
		t.Fatalf("unexpected second page: len=%d first=%q", len(page2), firstRequestID(page2))
	}
	page3, _ := store.RequestsPage(20, 40, "")
	if len(page3) != 5 || page3[0].RequestID != "pag-04" || page3[4].RequestID != "pag-00" {
		t.Fatalf("unexpected third page: len=%d", len(page3))
	}
	filtered, filteredTotal := store.RequestsPage(20, 0, "pag-07")
	if filteredTotal != 1 || len(filtered) != 1 || filtered[0].RequestID != "pag-07" {
		t.Fatalf("unexpected filtered page: total=%d len=%d", filteredTotal, len(filtered))
	}
}

func firstRequestID(records []RequestRecord) string {
	if len(records) == 0 {
		return ""
	}
	return records[0].RequestID
}

func TestLegacyHistoryMigratesToRequestRecords(t *testing.T) {
	dataDir := t.TempDir()
	placeholder := "{{" + "EMAIL_" + "jbkiuvbj" + "}}"
	legacy, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"entries": []map[string]any{{
			"original":    "legacy-secret-value",
			"placeholder": placeholder,
			"label":       "EMAIL",
			"count":       3,
			"action":      "mask",
		}},
	})
	if err != nil {
		t.Fatalf("marshal legacy history failed: %v", err)
	}
	if err := os.WriteFile(HistoryFilePath(dataDir), legacy, 0o600); err != nil {
		t.Fatalf("write legacy history failed: %v", err)
	}
	svc, err := NewServiceWithDataDir(DefaultConfig(), "", dataDir, nil)
	if err != nil {
		t.Fatalf("NewServiceWithDataDir failed: %v", err)
	}
	defer svc.Close()

	raw, err := os.ReadFile(HistoryFilePath(dataDir))
	if err != nil {
		t.Fatalf("read migrated history failed: %v", err)
	}
	var doc struct {
		SchemaVersion int             `json:"schema_version"`
		Requests      []RequestRecord `json:"requests"`
		Entries       json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode migrated history failed: %v", err)
	}
	if doc.SchemaVersion != requestHistorySchemaVersion || doc.Requests == nil || len(doc.Requests) != 0 || len(doc.Entries) != 0 {
		t.Fatalf("expected history.json upgraded to empty request-record schema, got: %s", string(raw))
	}
	resp, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind: "execution", RequestID: "legacy-restore", Body: []byte(`{"content":"` + placeholder + `"}`),
	})
	if err != nil {
		t.Fatalf("InterceptResponse failed: %v", err)
	}
	if !strings.Contains(string(resp.Body), "legacy-secret-value") {
		t.Fatalf("expected legacy mapping to seed vault, got: %s", string(resp.Body))
	}
}

func TestRequestStoreSizeCapPruning(t *testing.T) {
	histPath := filepath.Join(t.TempDir(), HistoryFileName)
	const maxBytes = 1024
	store, err := NewRequestStore(histPath, maxBytes)
	if err != nil {
		t.Fatalf("NewRequestStore failed: %v", err)
	}

	for i := range 30 {
		rec := RequestRecord{
			Timestamp: time.Now().UTC(),
			RequestID: fmt.Sprintf("req-%02d", i),
			Model:     "gpt-4o",
			Format:    "openai",
			Outcome:   "succeeded",
			Items: []RequestItem{{
				Original:    "secret_value_" + strings.Repeat("x", 40) + "_" + string(rune('A'+i)),
				Placeholder: fmt.Sprintf("{{SECRET_%07d}}", i),
				Label:       "SECRET",
				Source:      "test",
			}},
		}
		if err := store.Add(rec); err != nil {
			t.Fatalf("Add %d failed: %v", i, err)
		}
	}

	raw, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("read history file failed: %v", err)
	}
	if len(raw) > maxBytes {
		t.Fatalf("expected history.json <= %d bytes, got %d bytes", maxBytes, len(raw))
	}
	_, total := store.Requests(100, "")
	if total == 0 || total >= 30 {
		t.Fatalf("expected partial trimming to keep newest records under %d bytes, got total=%d", maxBytes, total)
	}
}

func TestRequestRecordsCaptureUsageGuardAndTiming(t *testing.T) {
	const guardDelay = 40 * time.Millisecond
	guardSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(guardDelay)
		_ = json.NewEncoder(w).Encode(map[string]any{"spans": []any{}})
	}))
	defer guardSrv.Close()

	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	cfg.AstrLinkGuard.ExternalEnabled = true
	cfg.AstrLinkGuard.Endpoint = guardSrv.URL
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	secret := "alice@corp-mail.com"
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"contact ` + secret + `"}]}`)
	masked, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "req-rec-1", TraceID: "trace-rec-1", SourceFormat: "openai", Model: "gpt-4o", Body: body,
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest failed: %v", err)
	}
	if len(masked.Body) == 0 || strings.Contains(string(masked.Body), secret) {
		t.Fatalf("expected masked request body, got: %s", string(masked.Body))
	}

	restored, err := svc.InterceptResponse(context.Background(), ResponseInterceptRequest{
		Kind: "execution", RequestID: "req-rec-1", Body: masked.Body,
	})
	if err != nil {
		t.Fatalf("InterceptResponse failed: %v", err)
	}
	if !strings.Contains(string(restored.Body), secret) {
		t.Fatalf("expected restored response body, got: %s", string(restored.Body))
	}

	svc.HandleRequestComplete(RequestCompletion{
		RequestID: "req-rec-1", TraceID: "trace-rec-1", Outcome: "succeeded", StatusCode: http.StatusOK, CompletedAt: time.Now(),
	})
	svc.HandleUsage(UsageRecord{
		RequestID: "exec-uuid-1",
		TraceID:   "trace-rec-1",
		Detail:    UsageDetail{InputTokens: 123, OutputTokens: 45, TotalTokens: 168},
	})

	snap := svc.StatsSnapshot()
	if len(snap.Requests) != 1 {
		t.Fatalf("expected 1 request record, got %d", len(snap.Requests))
	}
	rec := snap.Requests[0]
	if rec.InputTokens != 123 || rec.OutputTokens != 45 || rec.TotalTokens != 168 || !rec.UsageReported {
		t.Fatalf("unexpected token accounting: %+v", rec)
	}
	if !rec.GuardCalled || rec.GuardDurationMs <= 0 {
		t.Fatalf("expected Guard call with measured duration, got %+v", rec)
	}
	if rec.TotalMs < rec.GuardDurationMs {
		t.Fatalf("expected total duration >= Guard duration, got %+v", rec)
	}
	if rec.Outcome != "succeeded" || rec.StatusCode != http.StatusOK || rec.Action != "mask" {
		t.Fatalf("unexpected request status: %+v", rec)
	}
	if len(rec.Items) != 1 || rec.Items[0].Original != secret || !strings.HasPrefix(rec.Items[0].Placeholder, "{{EMAIL_") {
		t.Fatalf("unexpected masked items: %+v", rec.Items)
	}

	// Streaming request with usage arriving before completion.
	if _, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "req-rec-2", TraceID: "trace-rec-2", SourceFormat: "openai", Model: "gpt-4o", Stream: true, Body: body,
	}, true); err != nil {
		t.Fatalf("stream InterceptRequest failed: %v", err)
	}
	svc.HandleUsage(UsageRecord{RequestID: "exec-uuid-2", TraceID: "trace-rec-2", Detail: UsageDetail{InputTokens: 50, OutputTokens: 7}})
	svc.HandleRequestComplete(RequestCompletion{
		RequestID: "req-rec-2", TraceID: "trace-rec-2", Stream: true, Outcome: "succeeded", CompletedAt: time.Now(),
	})
	snap = svc.StatsSnapshot()
	if len(snap.Requests) != 2 {
		t.Fatalf("expected 2 request records, got %d", len(snap.Requests))
	}
	streamRec := snap.Requests[0]
	if streamRec.RequestID != "req-rec-2" || streamRec.InputTokens != 50 || streamRec.TotalTokens != 57 || !streamRec.Stream {
		t.Fatalf("unexpected streaming request record: %+v", streamRec)
	}

	// Requests without detections are not recorded.
	cleanBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello world"}]}`)
	if _, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "req-clean", TraceID: "trace-clean", SourceFormat: "openai", Model: "gpt-4o", Body: cleanBody,
	}, true); err != nil {
		t.Fatalf("clean InterceptRequest failed: %v", err)
	}
	svc.HandleRequestComplete(RequestCompletion{RequestID: "req-clean", TraceID: "trace-clean", Outcome: "succeeded", CompletedAt: time.Now()})
	if got := len(svc.StatsSnapshot().Requests); got != 2 {
		t.Fatalf("expected clean request to be omitted, got %d records", got)
	}

	if err := svc.ClearRequests(); err != nil {
		t.Fatalf("ClearRequests failed: %v", err)
	}
	if len(svc.StatsSnapshot().Requests) != 0 {
		t.Fatal("expected ClearRequests to drop persisted request records")
	}
}

func TestGuardScansFullMessageFields(t *testing.T) {
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	var mu sync.Mutex
	var received []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
			mu.Lock()
			received = append(received, req.Text)
			mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"spans": []any{}})
	}))
	defer srv.Close()

	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()
	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	cfg.AstrLinkGuard.ExternalEnabled = true
	cfg.AstrLinkGuard.Endpoint = srv.URL
	if err := svc.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}

	instructions := strings.Repeat("i", 900)
	system := strings.Repeat("s", 800)
	longUser := strings.Repeat("u", 1500)
	longAssistant := strings.Repeat("a", 1000)
	body, err := json.Marshal(map[string]any{
		"model":        "gpt-4o",
		"instructions": instructions,
		"system":       system,
		"messages": []map[string]string{
			{"role": "user", "content": longUser},
			{"role": "assistant", "content": longAssistant},
		},
	})
	if err != nil {
		t.Fatalf("marshal request failed: %v", err)
	}
	req := RequestInterceptRequest{
		RequestID: "guard-messages", TraceID: "trace-guard-messages",
		SourceFormat: "openai", Model: "gpt-4o", Body: body,
	}
	if _, err := svc.InterceptRequest(context.Background(), req, true); err != nil {
		t.Fatalf("InterceptRequest failed: %v", err)
	}

	mu.Lock()
	got := append([]string(nil), received...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("expected Guard to receive exactly 2 message fields, got %d", len(got))
	}
	seen := map[string]bool{}
	for _, text := range got {
		seen[text] = true
	}
	if !seen[longUser] || !seen[longAssistant] {
		t.Fatalf("expected full message contents without truncation, got lengths %v", []int{len(got[0]), len(got[1])})
	}
	if seen[instructions] || seen[system] {
		t.Fatal("expected non-message fields to stay out of Guard")
	}

	// after-auth pass must reuse the already processed request and skip Guard.
	if _, err := svc.InterceptRequest(context.Background(), req, false); err != nil {
		t.Fatalf("second InterceptRequest failed: %v", err)
	}
	mu.Lock()
	after := len(received)
	mu.Unlock()
	if after != 2 {
		t.Fatalf("expected Guard to be skipped on after-auth pass, received %d calls", after)
	}
}

func TestUpdateConfigRequiresDownloadedGuard(t *testing.T) {
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	if err := svc.UpdateConfig(cfg); err == nil {
		t.Fatal("expected enabling the built-in guard without downloaded assets to fail")
	}
}

func TestGuardExternalSwitchAndDraftHealth(t *testing.T) {
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "model": "astrlink-guard", "variant": "int8"})
	}))
	defer healthSrv.Close()
	endpoint := healthSrv.URL + "/detect"

	cfg := DefaultConfig()
	cfg.AstrLinkGuard.ExternalEnabled = true
	if _, err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected external_enabled without endpoint to fail validation")
	}

	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	// Saved endpoint with the external switch off must stay on the built-in path.
	localCfg := DefaultConfig()
	localCfg.AstrLinkGuard.Enabled = true
	localCfg.AstrLinkGuard.Endpoint = endpoint
	localCfg.AstrLinkGuard.ExternalEnabled = false
	if err := svc.UpdateConfig(localCfg); err == nil {
		t.Fatal("expected external_enabled=false to require built-in assets")
	}

	externalCfg := localCfg
	externalCfg.AstrLinkGuard.ExternalEnabled = true
	if err := svc.UpdateConfig(externalCfg); err != nil {
		t.Fatalf("expected external_enabled=true to enable without built-in assets: %v", err)
	}
	if status := svc.GuardStatus(context.Background(), false); status.Mode != "external" || status.Endpoint != endpoint {
		t.Fatalf("expected external guard mode, got: %+v", status)
	}

	// Draft endpoint health probe works without saving it to the active config.
	body, _ := json.Marshal(map[string]string{"endpoint": endpoint})
	res, err := svc.HandleManagement(context.Background(), http.MethodPost, MgmtBase+"/guard/health", nil, body, "test")
	if err != nil {
		t.Fatalf("guard health route failed: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from guard health, got %d", res.StatusCode)
	}
	var probe GuardStatus
	if err := json.Unmarshal(res.Body, &probe); err != nil {
		t.Fatalf("decode guard health failed: %v", err)
	}
	if !probe.Reachable || probe.Mode != "external" || probe.Model != "astrlink-guard" {
		t.Fatalf("expected reachable draft endpoint, got: %+v", probe)
	}

	invalid := svc.GuardHealth(context.Background(), "ftp://invalid")
	if invalid.Reachable || invalid.Error == "" {
		t.Fatalf("expected invalid endpoint probe error, got: %+v", invalid)
	}
}

func TestGuardConfigReuseIgnoresBuiltinEndpointChanges(t *testing.T) {
	base := DefaultConfig().AstrLinkGuard
	base.Enabled = true
	changedEndpoint := base
	changedEndpoint.Endpoint = "http://127.0.0.1:18081/detect"
	if !guardConfigReusable(base, changedEndpoint) {
		t.Fatal("built-in mode should reuse the running engine when only the saved external endpoint changes")
	}
	externalOn := changedEndpoint
	externalOn.ExternalEnabled = true
	if guardConfigReusable(changedEndpoint, externalOn) {
		t.Fatal("switching to external mode must recreate the guard client")
	}
	externalOther := externalOn
	externalOther.Endpoint = "http://127.0.0.1:18082/detect"
	if guardConfigReusable(externalOn, externalOther) {
		t.Fatal("changing the active external endpoint must recreate the guard client")
	}
}

func TestBuiltinGuardAndFailOpen(t *testing.T) {
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	if err := svc.guard.Prepare(context.Background()); err == nil {
		t.Fatal("expected in-memory guard without a data directory to fail preparation")
	}
	status := svc.GuardStatus(context.Background(), true)
	if status.Mode != "builtin" || status.ModelState != "error" {
		t.Fatalf("expected built-in guard to report a missing data directory, got: %+v", status)
	}

	content := "联系人：\u738b\u5efa\u56fd，电话 13800138000，地址：\u5317\u4eac\u5e02\u671d\u9633\u533a\u5efa\u56fd\u8def88\u53f7"
	body, err := json.Marshal(map[string]any{
		"model":    "gpt-4o",
		"messages": []map[string]string{{"role": "user", "content": content}},
	})
	if err != nil {
		t.Fatalf("marshal request failed: %v", err)
	}
	res, err := svc.InterceptRequest(context.Background(), RequestInterceptRequest{
		RequestID: "builtin-guard-1",
		Body:      body,
	}, true)
	if err != nil {
		t.Fatalf("InterceptRequest failed: %v", err)
	}
	masked := string(res.Body)
	if !strings.Contains(masked, "\u738b\u5efa\u56fd") {
		t.Fatalf("expected fail-open without an installed model to preserve the name, got: %s", masked)
	}

}
