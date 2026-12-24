package guard

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

func localORTLibraryPresent(dir string) bool {
	names, globs := ortLibraryPatterns()
	for _, root := range []string{dir, filepath.Dir(dir)} {
		if root == "" || root == "." {
			continue
		}
		for _, name := range names {
			if info, err := os.Stat(filepath.Join(root, name)); err == nil && !info.IsDir() {
				return true
			}
		}
		for _, pattern := range globs {
			if matches, _ := filepath.Glob(filepath.Join(root, pattern)); len(matches) > 0 {
				return true
			}
		}
	}
	return false
}

func TestONNXRuntimeBackendMatchesGo(t *testing.T) {
	dir := os.Getenv("CPA_MASKING_GUARD_ASSETS")
	if dir == "" {
		t.Skip("CPA_MASKING_GUARD_ASSETS not set")
	}
	if !localORTLibraryPresent(dir) {
		t.Skip("onnxruntime library not present next to model assets")
	}
	ortModel, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with ORT failed: %v", err)
	}
	defer ortModel.Close()
	if ortModel.Backend() != "ort" {
		t.Fatalf("expected ort backend, got %q", ortModel.Backend())
	}
	tok, err := loadTokenizer(filepath.Join(dir, "tokenizer.json"))
	if err != nil {
		t.Fatalf("load tokenizer failed: %v", err)
	}
	nt, err := loadNet(filepath.Join(dir, "model_int8.onnx"))
	if err != nil {
		t.Fatalf("load Go net failed: %v", err)
	}
	goModel := &Model{tok: tok, net: nt}

	texts := []string{
		"Contact " + "alice" + "@" + "example.org" + " or visit http://localhost:9200 for details.",
		"My account is sheepyu and private address is 1 Main Street.",
	}
	ortSpans := ortModel.FindBatch(texts)
	goSpans := goModel.FindBatch(texts)
	for i := range texts {
		if len(ortSpans[i]) != len(goSpans[i]) {
			t.Fatalf("text %d span count differs: ort=%+v go=%+v", i, ortSpans[i], goSpans[i])
		}
		for j := range goSpans[i] {
			o, g := ortSpans[i][j], goSpans[i][j]
			if o.Start != g.Start || o.End != g.End || o.Label != g.Label {
				t.Fatalf("text %d span %d differs: ort=%+v go=%+v", i, j, o, g)
			}
			if math.Abs(o.Score-g.Score) > 0.01 {
				t.Fatalf("text %d span %d score differs: ort=%f go=%f", i, j, o.Score, g.Score)
			}
		}
	}
}

func TestONNXRuntimeDisableFallsBackToGo(t *testing.T) {
	dir := os.Getenv("CPA_MASKING_GUARD_ASSETS")
	if dir == "" {
		t.Skip("CPA_MASKING_GUARD_ASSETS not set")
	}
	t.Setenv("CPA_MASKING_ORT_DISABLE", "1")
	model, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with ORT disabled failed: %v", err)
	}
	defer model.Close()
	if model.Backend() != "go" {
		t.Fatalf("expected go fallback backend, got %q", model.Backend())
	}
	if spans := model.FindBatch([]string{"visit http://localhost:9200"}); len(spans) != 1 || len(spans[0]) == 0 {
		t.Fatalf("expected Go backend to detect URL, got %+v", spans)
	}
}
