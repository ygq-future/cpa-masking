package masking

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"cpa-masking/internal/masking/guard"
)

const (
	guardModelRepo    = "QuantumNous/astrlink-guard"
	guardModelVariant = "int8"
)

var (
	errGuardNotReady         = errors.New("AstrLink Guard model is not ready")
	errGuardNoData           = errors.New("AstrLink Guard requires a persistent data directory")
	errGuardAssetsAbsent     = errors.New("AstrLink Guard model files are not downloaded")
	errGuardAssetsIncomplete = errors.New("AstrLink Guard model files are incomplete")
)

// guardState is the observable install/load state of the in-process model.
type guardState struct {
	mu         sync.RWMutex
	phase      string
	progress   int
	downloaded int64
	total      int64
	stage      string
	err        string
}

func (s *guardState) set(phase string, progress int, downloaded, total int64, stage string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phase = phase
	s.progress = progress
	s.downloaded = downloaded
	s.total = total
	s.stage = stage
	if err != nil {
		s.err = err.Error()
	} else if phase != "error" {
		s.err = ""
	}
}

func (s *guardState) snapshot() (phase string, progress int, downloaded, total int64, stage, errMsg string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.phase, s.progress, s.downloaded, s.total, s.stage, s.err
}

type guardAsset struct {
	name   string
	sha256 string
	size   int64
}

var guardModelAssets = []guardAsset{
	{name: "model_int8.onnx", sha256: "0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a", size: 330781},
	{name: "model_int8.onnx_data", sha256: "0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067", size: 37124608},
	{name: "tokenizer.json", sha256: "0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4", size: 1502881},
}

type localGuardEngine struct {
	cfg        AstrLinkGuardConfig
	threshold  float64
	skipLabels map[string]struct{}
	dataDir    string
	state      guardState

	baseCtx    context.Context
	baseCancel context.CancelFunc
	prepareMu  sync.Mutex
	mu         sync.Mutex
	model      *guard.Model
}

func newLocalGuardEngine(cfg AstrLinkGuardConfig, dataDir string) localGuard {
	ctx, cancel := context.WithCancel(context.Background())
	engine := &localGuardEngine{
		cfg:        cfg,
		threshold:  normalizeGuardThreshold(cfg.Threshold),
		skipLabels: normalizeGuardSkipLabels(cfg.SkipLabels),
		dataDir:    strings.TrimSpace(dataDir),
		baseCtx:    ctx,
		baseCancel: cancel,
	}
	switch {
	case cfg.Enabled:
		engine.state.set("loading", 0, 0, 0, "检查模型", nil)
	case guardAssetsReady(engine.dataDir):
		engine.state.set("downloaded", 100, 0, 0, "模型已下载", nil)
	default:
		engine.state.set("absent", 0, 0, 0, "", friendlyGuardAssetError(errGuardAssetsAbsent))
	}
	return engine
}

func (g *localGuardEngine) Prepare(ctx context.Context) error {
	g.prepareMu.Lock()
	defer g.prepareMu.Unlock()

	if phase, _, _, _, _, _ := g.state.snapshot(); phase == "ready" {
		return nil
	}
	if g.dataDir == "" && strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS")) == "" {
		g.state.set("error", 0, 0, 0, "", errGuardNoData)
		return errGuardNoData
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	modelDir, err := verifyGuardAssets(g.dataDir)
	if err != nil {
		phase := "incomplete"
		if errors.Is(err, errGuardAssetsAbsent) {
			phase = "absent"
		}
		g.state.set(phase, 0, 0, 0, "", friendlyGuardAssetError(err))
		return fmt.Errorf("%w: %v", errGuardNotReady, err)
	}
	g.state.set("loading", 0, 0, 0, "加载模型", nil)

	model, err := guard.Load(modelDir)
	if err != nil {
		g.state.set("error", 0, 0, 0, "模型加载失败", fmt.Errorf("加载 AstrLink Guard 模型失败: %w", err))
		return err
	}
	g.mu.Lock()
	g.model = model
	g.mu.Unlock()
	g.state.set("ready", 100, 0, 0, "模型已就绪", nil)
	return nil
}

// Download fetches the model files without loading them.
func (g *localGuardEngine) Download(ctx context.Context) error {
	g.prepareMu.Lock()
	defer g.prepareMu.Unlock()

	if phase, _, _, _, _, _ := g.state.snapshot(); phase == "ready" {
		return nil
	}
	if g.dataDir == "" && strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS")) == "" {
		g.state.set("error", 0, 0, 0, "", errGuardNoData)
		return errGuardNoData
	}
	if _, err := verifyGuardAssets(g.dataDir); err == nil {
		g.state.set("downloaded", 100, 0, 0, "模型已下载", nil)
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(g.baseCtx, cancel)
	defer stop()

	g.state.set("downloading", 0, 0, 0, "准备下载", nil)
	if err := downloadGuardAssets(ctx, g.dataDir, &g.state); err != nil {
		g.state.set("error", 0, 0, 0, "下载失败", err)
		return err
	}
	if _, err := verifyGuardAssets(g.dataDir); err != nil {
		g.state.set("error", 100, 0, 0, "校验失败", err)
		return err
	}
	g.state.set("downloaded", 100, 0, 0, "模型已下载", nil)
	return nil
}

func (g *localGuardEngine) Detect(ctx context.Context, text string) ([]Span, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	out, err := g.DetectBatch(ctx, []string{text})
	if len(out) == 0 {
		return nil, err
	}
	return out[0], err
}

func (g *localGuardEngine) DetectBatch(ctx context.Context, texts []string) ([][]Span, error) {
	out := make([][]Span, len(texts))
	hasText := false
	for _, text := range texts {
		if strings.TrimSpace(text) != "" {
			hasText = true
			break
		}
	}
	if !hasText {
		return out, nil
	}
	if phase, _, _, _, _, _ := g.state.snapshot(); phase != "ready" {
		return out, errGuardNotReady
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}

	g.mu.Lock()
	model := g.model
	g.mu.Unlock()
	if model == nil {
		return out, errGuardNotReady
	}

	found := model.FindBatch(texts)
	for i, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		spans := found[i]
		filtered := make([]Span, 0, len(spans))
		for _, sp := range spans {
			if sp.Score < g.threshold {
				continue
			}
			label := mapGuardLabel(sp.Label)
			if _, ignored := g.skipLabels[strings.ToLower(label)]; ignored {
				continue
			}
			if sp.Start < 0 || sp.End > len(text) || sp.Start >= sp.End {
				continue
			}
			filtered = append(filtered, Span{
				Start:  sp.Start,
				End:    sp.End,
				Label:  label,
				Source: "astrlink_guard",
				Score:  sp.Score,
			})
		}
		out[i] = filtered
	}
	return out, nil
}

func (g *localGuardEngine) Status() GuardStatus {
	phase, progress, downloaded, total, stage, errMsg := g.state.snapshot()
	engine := "go"
	runtimeDetail := "进程内 Go INT8 推理"
	g.mu.Lock()
	model := g.model
	g.mu.Unlock()
	if model != nil && model.Backend() == "ort" {
		engine = "ort"
		runtimeDetail = "进程内 ONNX Runtime INT8 推理"
	}
	status := GuardStatus{
		Enabled:       g.cfg.Enabled,
		Mode:          "builtin",
		Model:         guardModelRepo,
		Variant:       guardModelVariant,
		Engine:        engine,
		ModelState:    phase,
		Progress:      progress,
		Downloaded:    downloaded,
		Total:         total,
		Stage:         stage,
		Error:         errMsg,
		WorkerState:   "in-process",
		RuntimeDetail: runtimeDetail,
	}
	if phase == "" {
		status.ModelState = "absent"
	}
	if phase == "ready" {
		status.Reachable = true
		status.RuntimeReady = true
	}
	status.ModelDir, _ = guardStatusPaths(g.dataDir)
	return status
}

func (g *localGuardEngine) Close() error {
	g.baseCancel()
	g.prepareMu.Lock()
	defer g.prepareMu.Unlock()
	g.mu.Lock()
	model := g.model
	g.model = nil
	g.mu.Unlock()
	if model != nil {
		model.Close()
	}
	runtime.GC()
	debug.FreeOSMemory()
	return nil
}

// guardAssetsReady reports whether the model files are present and verified.
func guardAssetsReady(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" && strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS")) == "" {
		return false
	}
	_, err := verifyGuardAssets(dataDir)
	return err == nil
}

func guardStatusPaths(dataDir string) (string, string) {
	if override := strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS")); override != "" {
		return override, ""
	}
	if strings.TrimSpace(dataDir) == "" {
		return "", ""
	}
	return filepath.Join(dataDir, "guard", "model"), ""
}

func verifyGuardAssets(dataDir string) (string, error) {
	modelDir := strings.TrimSpace(os.Getenv("CPA_MASKING_GUARD_ASSETS"))
	if modelDir == "" {
		if strings.TrimSpace(dataDir) == "" {
			return "", errGuardNoData
		}
		modelDir = filepath.Join(dataDir, "guard", "model")
	}

	missing := make([]string, 0, len(guardModelAssets))
	for _, item := range guardModelAssets {
		if !fileMatches(filepath.Join(modelDir, item.name), item.sha256) {
			missing = append(missing, item.name)
		}
	}
	if len(missing) == 0 {
		return modelDir, nil
	}
	if !guardAssetsPresent(modelDir) {
		return "", errGuardAssetsAbsent
	}
	return "", fmt.Errorf("%w: %s", errGuardAssetsIncomplete, strings.Join(missing, ", "))
}

func guardAssetsPresent(modelDir string) bool {
	for _, item := range guardModelAssets {
		if info, err := os.Stat(filepath.Join(modelDir, item.name)); err == nil && info.Size() > 0 {
			return true
		}
		if info, err := os.Stat(filepath.Join(modelDir, item.name+".part")); err == nil && info.Size() > 0 {
			return true
		}
	}
	return false
}

func friendlyGuardAssetError(err error) error {
	switch {
	case errors.Is(err, errGuardAssetsAbsent):
		return errors.New("AstrLink Guard 模型文件未下载，请先在面板点击“下载模型”")
	case errors.Is(err, errGuardAssetsIncomplete):
		return fmt.Errorf("AstrLink Guard 模型文件不完整，请重新下载：%v", err)
	default:
		return err
	}
}

func downloadGuardAssets(ctx context.Context, dataDir string, state *guardState) error {
	modelDir := filepath.Join(dataDir, "guard", "model")
	if err := os.MkdirAll(modelDir, 0o755); err != nil {
		return err
	}

	total := int64(0)
	for _, item := range guardModelAssets {
		total += item.size
	}
	done := int64(0)
	for _, item := range guardModelAssets {
		dest := filepath.Join(modelDir, item.name)
		if !fileMatches(dest, item.sha256) {
			urls := []string{
				"https://hf-mirror.com/" + guardModelRepo + "/resolve/main/" + guardModelVariant + "/" + item.name,
				"https://huggingface.co/" + guardModelRepo + "/resolve/main/" + guardModelVariant + "/" + item.name,
			}
			if err := downloadVerified(ctx, urls, dest, item.sha256, item.size, state, "下载 "+item.name); err != nil {
				return err
			}
		}
		done += item.size
		percent := 100
		if total > 0 {
			percent = int(done * 100 / total)
		}
		state.set("downloading", percent, done, total, "校验 "+item.name, nil)
	}
	return nil
}

func downloadVerified(ctx context.Context, urls []string, dest, wantSHA string, size int64, state *guardState, stage string) error {
	if fileMatches(dest, wantSHA) {
		return nil
	}
	var lastErr error
	for _, url := range urls {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := downloadOne(ctx, url, dest, wantSHA, size, state, stage); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("no download mirror configured")
	}
	return fmt.Errorf("download %s: %w", filepath.Base(dest), lastErr)
}

func downloadOne(ctx context.Context, url, dest, wantSHA string, size int64, state *guardState, stage string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "cpa-masking")
	client := &http.Client{Timeout: 30 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	total := resp.ContentLength
	if total <= 0 {
		total = size
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp := dest + ".part"
	file, err := os.Create(tmp)
	if err != nil {
		return err
	}
	hash := sha256.New()
	written := int64(0)
	buf := make([]byte, 128*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = file.Close()
			_ = os.Remove(tmp)
			return err
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := file.Write(buf[:n]); err != nil {
				_ = file.Close()
				_ = os.Remove(tmp)
				return err
			}
			_, _ = hash.Write(buf[:n])
			written += int64(n)
			percent := 0
			if total > 0 {
				percent = int(written * 100 / total)
			}
			state.set("downloading", percent, written, total, stage, nil)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = file.Close()
			_ = os.Remove(tmp)
			return readErr
		}
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(sum, wantSHA) {
		_ = os.Remove(tmp)
		return fmt.Errorf("checksum mismatch: got %s want %s", sum, wantSHA)
	}
	return os.Rename(tmp, dest)
}

func fileMatches(path, wantSHA string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	if wantSHA == "" {
		return true
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), wantSHA)
}
