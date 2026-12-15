package masking

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardPrepareDoesNotDownload(t *testing.T) {
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	cfg := DefaultConfig().AstrLinkGuard
	cfg.Enabled = true

	engine := newLocalGuardEngine(cfg, t.TempDir())
	if err := engine.Prepare(context.Background()); err == nil {
		t.Fatal("expected Prepare to fail without downloaded model files")
	}
	status := engine.Status()
	if status.ModelState != "absent" {
		t.Fatalf("expected absent model state, got %q", status.ModelState)
	}
	if !strings.Contains(status.Error, "模型文件未下载") {
		t.Fatalf("expected friendly missing-model error, got %q", status.Error)
	}
	if _, err := os.Stat(filepath.Join(engine.(*localGuardEngine).dataDir, "guard")); !os.IsNotExist(err) {
		t.Fatalf("Prepare must not create model files, stat err: %v", err)
	}
}

func TestGuardManualDownloadAndDetect(t *testing.T) {
	if os.Getenv("CPA_MASKING_GUARD_INSTALL") != "1" {
		t.Skip("set CPA_MASKING_GUARD_INSTALL=1 to download the model")
	}
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	cfg := DefaultConfig().AstrLinkGuard
	cfg.Enabled = true
	cfg.Threshold = 0.5

	engine := newLocalGuardEngine(cfg, t.TempDir())
	defer func() { _ = engine.Close() }()

	if err := engine.Prepare(context.Background()); err == nil {
		t.Fatal("expected Prepare to fail before download")
	}
	if err := engine.Download(context.Background()); err != nil {
		t.Fatalf("download guard assets: %v", err)
	}
	if status := engine.Status(); status.ModelState != "downloaded" {
		t.Fatalf("expected downloaded state, got %q", status.ModelState)
	}
	if err := engine.Prepare(context.Background()); err != nil {
		t.Fatalf("prepare guard: %v", err)
	}
	spans, err := engine.Detect(context.Background(), "我叫\u5f20\u4e09，住在\u5317\u4eac\u5e02\u671d\u9633\u533a\u5efa\u56fd\u8def88\u53f7。")
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if len(spans) == 0 {
		t.Fatal("expected at least one span")
	}
	foundPerson := false
	for _, span := range spans {
		if span.Label == "PERSON" {
			foundPerson = true
		}
		if span.Start < 0 || span.End > len("我叫\u5f20\u4e09，住在\u5317\u4eac\u5e02\u671d\u9633\u533a\u5efa\u56fd\u8def88\u53f7。") {
			t.Fatalf("span out of range: %+v", span)
		}
	}
	if !foundPerson {
		t.Fatalf("expected a PERSON span, got %+v", spans)
	}
	if !strings.Contains(engine.Status().Engine, "go") {
		t.Fatalf("expected Go engine, got %q", engine.Status().Engine)
	}
}

func TestGuardDetectWithLocalModel(t *testing.T) {
	dir := strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS"))
	if dir == "" {
		t.Skip("set CPA_MASKING_GUARD_ASSETS to a model directory")
	}
	cfg := DefaultConfig().AstrLinkGuard
	cfg.Enabled = true
	cfg.Threshold = 0.5

	engine := newLocalGuardEngine(cfg, "")
	defer func() { _ = engine.Close() }()
	if err := engine.Prepare(context.Background()); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	text := "我叫\u5f20\u4e09，住在\u5317\u4eac\u5e02\u671d\u9633\u533a\u5efa\u56fd\u8def88\u53f7，电话13800138000。"
	spans, err := engine.Detect(context.Background(), text)
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if len(spans) == 0 {
		t.Fatal("expected spans")
	}
	for _, span := range spans {
		if span.Start < 0 || span.End > len(text) || span.Start >= span.End {
			t.Fatalf("bad span: %+v", span)
		}
	}
	t.Logf("spans: %+v", spans)
}

func TestGuardStartsLoadingWhenEnabled(t *testing.T) {
	cfg := DefaultConfig().AstrLinkGuard
	cfg.Enabled = true
	client := NewAstrLinkGuardClientWithDataDir(cfg, t.TempDir())
	if got := client.Status().ModelState; got != "loading" {
		t.Fatalf("expected enabled guard to start in loading state, got %q", got)
	}
}

func BenchmarkGuardDetect(b *testing.B) {
	dir := os.Getenv("CPA_MASKING_GUARD_ASSETS")
	if dir == "" {
		b.Skip("set CPA_MASKING_GUARD_ASSETS to a model directory")
	}
	cfg := DefaultConfig().AstrLinkGuard
	cfg.Enabled = true
	client := NewAstrLinkGuardClientWithDataDir(cfg, "")
	if err := client.Prepare(context.Background()); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	text := "联系人：王建国，电话 13800138000，地址：北京市朝阳区建国路88号"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := client.Detect(context.Background(), text); err != nil {
			b.Fatal(err)
		}
	}
}

func TestValidateConfigGuardEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Endpoint = "  http://127.0.0.1:8765/detect/  "
	normalized, err := ValidateConfig(cfg)
	if err != nil {
		t.Fatalf("expected valid endpoint, got %v", err)
	}
	if normalized.AstrLinkGuard.Endpoint != "http://127.0.0.1:8765/detect" {
		t.Fatalf("expected trimmed endpoint, got %q", normalized.AstrLinkGuard.Endpoint)
	}

	cfg.AstrLinkGuard.Endpoint = "ftp://127.0.0.1:8765/detect"
	if _, err := ValidateConfig(cfg); err == nil {
		t.Fatal("expected ftp scheme to be rejected")
	}
}

func TestExternalGuardDetectHealthAndFailOpen(t *testing.T) {
	t.Setenv("CPA_MASKING_GUARD_ASSETS", "")
	var failDetect bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "ok",
				"model":   "astrlink-guard",
				"variant": "external",
			})
		case "/detect":
			if failDetect {
				http.Error(w, "upstream busy", http.StatusServiceUnavailable)
				return
			}
			var req struct {
				Text      string  `json:"text"`
				Threshold float64 `json:"threshold"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"spans": []map[string]any{
					{"start": 2, "end": 4, "label": "private_person", "score": 0.95},
					{"start": 7, "end": 16, "label": "private_address", "score": 0.91},
					{"start": 0, "end": 2, "label": "private_person", "score": 0.4},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc, err := NewService(DefaultConfig(), "", nil)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	defer svc.Close()

	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	cfg.AstrLinkGuard.Endpoint = srv.URL + "/detect"
	cfg.AstrLinkGuard.Threshold = 0.8
	cfg.AstrLinkGuard.SkipLabels = []string{"ADDRESS"}
	if err := svc.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig with external endpoint should not require local assets: %v", err)
	}

	status := svc.GuardStatus(context.Background(), true)
	if status.Mode != "external" || !status.Reachable || status.Model != "astrlink-guard" || status.Endpoint != cfg.AstrLinkGuard.Endpoint {
		t.Fatalf("unexpected external guard status: %+v", status)
	}
	if _, err := svc.StartGuardDownload(); err == nil {
		t.Fatal("expected StartGuardDownload to reject external guard mode")
	}

	const sampleText = "我叫张三，住在北京市朝阳区建国路88号"
	preview, err := svc.Preview(context.Background(), sampleText, nil)
	if err != nil {
		t.Fatalf("Preview failed: %v", err)
	}
	if !strings.Contains(preview.Masked, "{{PERSON_") || strings.Contains(preview.Masked, "张三") {
		t.Fatalf("expected PERSON to be masked, got %q", preview.Masked)
	}
	if !strings.Contains(preview.Masked, "北京市朝阳区建国路88号") {
		t.Fatalf("expected ADDRESS to be skipped via skip_labels, got %q", preview.Masked)
	}
	if preview.Restored != sampleText {
		t.Fatalf("expected full restoration, got %q", preview.Restored)
	}

	failDetect = true
	failPreview, err := svc.Preview(context.Background(), "我叫李四", nil)
	if err != nil {
		t.Fatalf("expected fail-open when external guard errors, got %v", err)
	}
	if failPreview.Masked != "我叫李四" || failPreview.GuardError == "" {
		t.Fatalf("expected fail-open text and guard_error, got %+v", failPreview)
	}
}
