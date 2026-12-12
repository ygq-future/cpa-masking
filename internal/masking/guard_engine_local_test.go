package masking

import (
	"context"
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
