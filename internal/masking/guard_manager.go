package masking

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	guardModelRepo      = "QuantumNous/astrlink-guard"
	guardModelVariant   = "int8"
	guardEstimatedBytes = 40 * 1024 * 1024
)

var defaultGuardMirrorURLs = []string{
	"https://huggingface.co/QuantumNous/astrlink-guard/resolve/main/int8",
	"https://hf-mirror.com/QuantumNous/astrlink-guard/resolve/main/int8",
}

var guardModelFiles = []struct {
	name     string
	required bool
}{
	{name: "CHECKSUMS.json", required: false},
	{name: "astrlink-model.json", required: false},
	{name: "config.json", required: true},
	{name: "label_mapping.json", required: false},
	{name: "labels.json", required: true},
	{name: "model_int8.onnx", required: true},
	{name: "model_int8.onnx_data", required: true},
	{name: "tokenizer.json", required: true},
	{name: "tokenizer_config.json", required: false},
}

var requiredGuardModelFiles = []string{
	"config.json",
	"labels.json",
	"model_int8.onnx",
	"model_int8.onnx_data",
	"tokenizer.json",
}

// GuardDownloadProgress reports live model download and runtime setup progress.
type GuardDownloadProgress struct {
	Percent         int    `json:"percent"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	CurrentFile     string `json:"current_file,omitempty"`
	StageMessage    string `json:"stage_message,omitempty"`
}

// GuardStatus summarizes AstrLink Guard model installation, download, runtime, and worker health.
type GuardStatus struct {
	Enabled          bool                   `json:"enabled"`
	Reachable        bool                   `json:"reachable"`
	Endpoint         string                 `json:"endpoint,omitempty"`
	LatencyMs        int64                  `json:"latency_ms,omitempty"`
	Model            string                 `json:"model,omitempty"`
	Variant          string                 `json:"variant,omitempty"`
	Error            string                 `json:"error,omitempty"`
	ModelInstalled   bool                   `json:"model_installed"`
	ModelDir         string                 `json:"model_dir,omitempty"`
	ModelSizeBytes   int64                  `json:"model_size_bytes,omitempty"`
	RuntimeReady     bool                   `json:"runtime_ready"`
	RuntimeDetail    string                 `json:"runtime_detail,omitempty"`
	DownloadState    string                 `json:"download_state"`
	DownloadProgress *GuardDownloadProgress `json:"download_progress,omitempty"`
	WorkerState      string                 `json:"worker_state"`
}

// GuardManager manages downloading the local AstrLink Guard ONNX model, preparing its Python
// runtime when needed, and automatically starting/stopping the background inference worker.
type GuardManager struct {
	mu               sync.Mutex
	modelsRoot       string
	int8Dir          string
	rootCtx          context.Context
	rootCancel       context.CancelFunc
	desiredEnabled   bool
	externalEndpoint string

	downloadState  string
	downloadCancel context.CancelFunc
	downloadDone   chan struct{}
	downloadErr    string
	progress       *GuardDownloadProgress

	runtimeChecked bool
	runtimeReady   bool
	runtimeDetail  string

	workerState    string
	workerEndpoint string
	workerError    string
	workerCancel   context.CancelFunc
	workerDone     chan struct{}
	workerSeq      uint64

	logFn func(level, msg string)

	// Test hooks (optional)
	baseURLs        []string
	httpClient      *http.Client
	ensureRuntimeFn func(context.Context) (string, error)
	startWorkerFn   func(context.Context, string) (string, func() error, error)
}

// NewGuardManager creates a GuardManager rooted at modelsRoot (typically <dataDir>/models/astrlink-guard).
func NewGuardManager(modelsRoot string, logFn func(level, msg string)) *GuardManager {
	trimmed := strings.TrimSpace(modelsRoot)
	if trimmed == "" {
		trimmed = ModelsDirPath(DefaultDataDir)
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())

	var mirrors []string
	if hfEndpoint := strings.TrimRight(strings.TrimSpace(os.Getenv("HF_ENDPOINT")), "/"); hfEndpoint != "" {
		mirrors = append(mirrors, hfEndpoint+"/QuantumNous/astrlink-guard/resolve/main/int8")
	}
	mirrors = append(mirrors, defaultGuardMirrorURLs...)

	return &GuardManager{
		modelsRoot:    trimmed,
		int8Dir:       filepath.Join(trimmed, guardModelVariant),
		rootCtx:       rootCtx,
		rootCancel:    rootCancel,
		downloadState: "idle",
		workerState:   "stopped",
		logFn:         logFn,
		baseURLs:      mirrors,
		httpClient: &http.Client{
			Timeout: 10 * time.Minute,
		},
	}
}

// SetExternalEndpoint overrides the managed worker when an explicit non-default endpoint is configured.
func (g *GuardManager) SetExternalEndpoint(endpoint string) {
	if g == nil {
		return
	}
	trimmed := strings.TrimSpace(endpoint)
	if trimmed == defaultGuardEndpoint {
		trimmed = ""
	}

	g.mu.Lock()
	g.externalEndpoint = trimmed
	if trimmed != "" {
		g.stopWorkerLocked()
		g.workerState = "external"
		g.workerEndpoint = ""
		g.workerError = ""
	} else if g.workerState == "external" {
		g.workerState = "stopped"
	}
	g.mu.Unlock()
}

// LiveEndpoint returns the active /detect URL when a worker or external endpoint is ready.
func (g *GuardManager) LiveEndpoint() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.externalEndpoint != "" {
		return g.externalEndpoint
	}
	if g.workerState == "running" {
		return g.workerEndpoint
	}
	return ""
}

// IsModelInstalled reports whether all required int8 model files exist on disk and returns total byte size.
func (g *GuardManager) IsModelInstalled() (bool, int64) {
	if g == nil || strings.TrimSpace(g.int8Dir) == "" {
		return false, 0
	}
	for _, name := range requiredGuardModelFiles {
		info, err := os.Stat(filepath.Join(g.int8Dir, name))
		if err != nil || info.IsDir() || info.Size() == 0 {
			return false, 0
		}
	}
	var total int64
	for _, spec := range guardModelFiles {
		info, err := os.Stat(filepath.Join(g.int8Dir, spec.name))
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
	}
	return true, total
}

// SyncEnabled aligns the managed local worker lifecycle with enabled.
func (g *GuardManager) SyncEnabled(enabled bool) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.desiredEnabled = enabled
	external := g.externalEndpoint
	if external != "" {
		g.stopWorkerLocked()
		g.workerState = "external"
		g.workerError = ""
		g.mu.Unlock()
		return
	}
	if !enabled {
		g.stopWorkerLocked()
		g.workerState = "stopped"
		g.workerError = ""
		g.mu.Unlock()
		return
	}

	installed, _ := g.IsModelInstalled()
	if !installed {
		g.stopWorkerLocked()
		g.workerState = "stopped"
		if g.downloadState == "downloading" || g.downloadState == "preparing" {
			g.workerError = "模型下载完成后将自动启动"
		} else {
			g.workerError = "模型尚未下载，请先点击「下载模型」"
		}
		g.mu.Unlock()
		return
	}

	if g.workerState == "running" || g.workerState == "starting" {
		g.mu.Unlock()
		return
	}
	g.startWorkerLocked()
	g.mu.Unlock()
}

// StartDownload asynchronously downloads the int8 model files and prepares Python inference dependencies.
func (g *GuardManager) StartDownload() GuardStatus {
	if g == nil {
		return GuardStatus{DownloadState: "error", Error: "guard manager unavailable"}
	}
	g.mu.Lock()
	if g.downloadState == "downloading" || g.downloadState == "preparing" {
		g.mu.Unlock()
		return g.Status(context.Background(), false)
	}
	ctx, cancel := context.WithCancel(g.rootCtx)
	done := make(chan struct{})
	g.downloadState = "downloading"
	g.downloadCancel = cancel
	g.downloadDone = done
	g.downloadErr = ""
	g.progress = &GuardDownloadProgress{
		Percent:      0,
		TotalBytes:   guardEstimatedBytes,
		StageMessage: "准备下载 AstrLink Guard INT8 模型...",
	}
	g.mu.Unlock()

	go g.runDownload(ctx, done)
	return g.Status(context.Background(), false)
}

// CancelDownload aborts an active model download and cleans up temporary files.
func (g *GuardManager) CancelDownload() GuardStatus {
	if g == nil {
		return GuardStatus{}
	}
	g.mu.Lock()
	cancel := g.downloadCancel
	done := g.downloadDone
	if g.downloadState == "downloading" || g.downloadState == "preparing" {
		g.downloadState = "idle"
		g.downloadErr = ""
		g.progress = nil
	}
	g.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	g.cleanupTempFiles()
	return g.Status(context.Background(), false)
}

// DeleteModel stops any running worker, cancels active downloads, and removes downloaded model files.
func (g *GuardManager) DeleteModel() error {
	if g == nil {
		return nil
	}
	g.CancelDownload()

	g.mu.Lock()
	g.stopWorkerLocked()
	g.workerState = "stopped"
	g.workerError = ""
	g.downloadState = "idle"
	g.downloadErr = ""
	g.progress = nil
	int8Dir := g.int8Dir
	g.mu.Unlock()

	if err := os.RemoveAll(int8Dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove model directory: %w", err)
	}
	return nil
}

// Close cancels downloads and terminates the managed worker cleanly.
func (g *GuardManager) Close() {
	if g == nil {
		return
	}
	g.rootCancel()

	g.mu.Lock()
	dDone := g.downloadDone
	wDone := g.workerDone
	g.mu.Unlock()

	for _, ch := range []chan struct{}{dDone, wDone} {
		if ch == nil {
			continue
		}
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
		}
	}
}

// Status returns a snapshot of model installation, download progress, runtime availability, and worker health.
func (g *GuardManager) Status(ctx context.Context, probe bool) GuardStatus {
	if g == nil {
		return GuardStatus{DownloadState: "idle", WorkerState: "stopped"}
	}

	installed, sizeBytes := g.IsModelInstalled()

	g.mu.Lock()
	enabled := g.desiredEnabled
	external := g.externalEndpoint
	dlState := g.downloadState
	dlErr := g.downloadErr
	var progressCopy *GuardDownloadProgress
	if g.progress != nil {
		cp := *g.progress
		progressCopy = &cp
	}
	wState := g.workerState
	wEndpoint := g.workerEndpoint
	wErr := g.workerError
	rtChecked := g.runtimeChecked
	rtReady := g.runtimeReady
	rtDetail := g.runtimeDetail
	modelsRoot := g.modelsRoot
	int8Dir := g.int8Dir
	g.mu.Unlock()

	if !rtChecked {
		if pyPath, detail, err := g.probeExistingPython(ctx); err == nil && pyPath != "" {
			rtReady = true
			rtDetail = detail
		} else if detail != "" {
			rtDetail = detail
		}
		g.mu.Lock()
		g.runtimeChecked = true
		g.runtimeReady = rtReady
		g.runtimeDetail = rtDetail
		g.mu.Unlock()
	}

	if dlState == "idle" && installed {
		dlState = "completed"
	}

	status := GuardStatus{
		Enabled:          enabled,
		Model:            guardModelRepo,
		Variant:          guardModelVariant,
		ModelInstalled:   installed,
		ModelDir:         int8Dir,
		ModelSizeBytes:   sizeBytes,
		RuntimeReady:     rtReady,
		RuntimeDetail:    rtDetail,
		DownloadState:    dlState,
		DownloadProgress: progressCopy,
		WorkerState:      wState,
	}

	targetEndpoint := external
	if targetEndpoint == "" {
		targetEndpoint = wEndpoint
	}
	status.Endpoint = targetEndpoint

	switch {
	case external != "" && enabled:
		if probe {
			h := CheckGuardHealth(ctx, AstrLinkGuardConfig{Enabled: true, Endpoint: external, TimeoutMs: 2000})
			status.Reachable = h.Reachable
			status.LatencyMs = h.LatencyMs
			if h.Model != "" {
				status.Model = h.Model
			}
			if h.Variant != "" {
				status.Variant = h.Variant
			}
			status.Error = h.Error
		}
	case wState == "running" && wEndpoint != "":
		if probe {
			h := CheckGuardHealth(ctx, AstrLinkGuardConfig{Enabled: true, Endpoint: wEndpoint, TimeoutMs: 2000})
			status.Reachable = h.Reachable
			status.LatencyMs = h.LatencyMs
			if h.Model != "" {
				status.Model = h.Model
			}
			if h.Variant != "" {
				status.Variant = h.Variant
			}
			status.Error = h.Error
		} else {
			status.Reachable = true
		}
	case wState == "starting":
		status.Error = "本地推理服务正在启动..."
	case dlState == "error" && dlErr != "":
		status.Error = dlErr
	case wErr != "":
		status.Error = wErr
	}

	if status.ModelDir == "" && modelsRoot != "" {
		status.ModelDir = filepath.Join(modelsRoot, guardModelVariant)
	}
	return status
}

func (g *GuardManager) runDownload(ctx context.Context, done chan struct{}) {
	defer func() {
		g.mu.Lock()
		g.downloadCancel = nil
		if g.downloadDone == done {
			g.downloadDone = nil
		}
		g.mu.Unlock()
		close(done)
	}()

	if err := os.MkdirAll(g.int8Dir, 0o755); err != nil {
		g.failDownload(fmt.Errorf("创建模型目录失败: %w", err))
		return
	}

	completedBytes, err := g.downloadAllModelFiles(ctx)
	if err != nil {
		g.cleanupTempFiles()
		if ctx.Err() != nil {
			return
		}
		g.failDownload(err)
		return
	}

	g.setProgress("preparing", 99, completedBytes, max(completedBytes, guardEstimatedBytes), "", "正在检查或准备 Python 本地推理依赖...")

	runtimeFn := g.ensureRuntime
	if g.ensureRuntimeFn != nil {
		runtimeFn = g.ensureRuntimeFn
	}
	pyPath, err := runtimeFn(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		g.failDownload(err)
		return
	}

	g.mu.Lock()
	g.runtimeChecked = true
	g.runtimeReady = true
	g.runtimeDetail = pyPath
	g.downloadState = "completed"
	g.downloadErr = ""
	_, totalSize := g.IsModelInstalled()
	g.progress = &GuardDownloadProgress{
		Percent:         100,
		DownloadedBytes: totalSize,
		TotalBytes:      totalSize,
		StageMessage:    "模型与推理环境已就绪",
	}
	shouldStart := g.desiredEnabled && g.externalEndpoint == "" && g.workerState != "running" && g.workerState != "starting"
	if shouldStart {
		g.startWorkerLocked()
	}
	g.mu.Unlock()

	g.logf("info", "astrlink-guard int8 model ready (%d bytes)", totalSize)
}

func (g *GuardManager) downloadAllModelFiles(ctx context.Context) (int64, error) {
	if len(g.baseURLs) == 0 {
		return 0, errors.New("未配置模型下载地址")
	}

	var checksums map[string]string
	var activeBase string
	var completedBytes int64
	estimatedTotal := int64(guardEstimatedBytes)

	for idx, spec := range guardModelFiles {
		if ctx.Err() != nil {
			return completedBytes, ctx.Err()
		}

		dstPath := filepath.Join(g.int8Dir, spec.name)
		var size int64
		var err error
		if idx == 0 || activeBase == "" {
			for _, base := range g.baseURLs {
				size, err = g.downloadSingleFile(ctx, base, spec.name, dstPath, completedBytes, &estimatedTotal, checksums[spec.name])
				if err == nil {
					activeBase = base
					break
				}
				if errors.Is(err, errHTTPNotFound) && !spec.required {
					activeBase = base
					err = nil
					size = 0
					break
				}
				if ctx.Err() != nil {
					return completedBytes, ctx.Err()
				}
			}
		} else {
			size, err = g.downloadSingleFile(ctx, activeBase, spec.name, dstPath, completedBytes, &estimatedTotal, checksums[spec.name])
			if errors.Is(err, errHTTPNotFound) && !spec.required {
				err = nil
				size = 0
			}
		}
		if err != nil {
			return completedBytes, fmt.Errorf("下载 %s 失败: %w", spec.name, err)
		}

		completedBytes += size
		if spec.name == "CHECKSUMS.json" && size > 0 {
			if raw, readErr := os.ReadFile(dstPath); readErr == nil {
				checksums = parseChecksumsJSON(raw)
			}
		}
	}

	return completedBytes, nil
}

var errHTTPNotFound = errors.New("http 404 not found")

func (g *GuardManager) downloadSingleFile(
	ctx context.Context,
	baseURL string,
	filename string,
	dstPath string,
	completedBefore int64,
	estimatedTotal *int64,
	expectedSHA256 string,
) (int64, error) {
	urlStr := strings.TrimRight(baseURL, "/") + "/" + filename
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return 0, err
	}

	client := g.httpClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return 0, errHTTPNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}

	tmp, err := os.CreateTemp(g.int8Dir, filename+".tmp-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if resp.ContentLength > 0 && completedBefore+resp.ContentLength > *estimatedTotal {
		*estimatedTotal = completedBefore + resp.ContentLength
	}

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var written int64
	lastTick := time.Time{}

	g.setProgress("downloading", calcDownloadPercent(completedBefore, *estimatedTotal), completedBefore, *estimatedTotal, filename, "正在下载 "+filename)

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, wErr := tmp.Write(chunk); wErr != nil {
				_ = tmp.Close()
				return 0, wErr
			}
			_, _ = hasher.Write(chunk)
			written += int64(n)
			totalNow := completedBefore + written
			if totalNow > *estimatedTotal {
				*estimatedTotal = totalNow
			}
			now := time.Now()
			if lastTick.IsZero() || now.Sub(lastTick) >= 120*time.Millisecond {
				lastTick = now
				g.setProgress("downloading", calcDownloadPercent(totalNow, *estimatedTotal), totalNow, *estimatedTotal, filename, "正在下载 "+filename)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			_ = tmp.Close()
			return 0, readErr
		}
	}

	if err := tmp.Close(); err != nil {
		return 0, err
	}

	if expectedSHA256 != "" {
		actual := hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(actual, expectedSHA256) {
			return 0, fmt.Errorf("SHA-256 校验不匹配 (%s)", filename)
		}
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return 0, err
	}
	cleanup = false

	totalNow := completedBefore + written
	g.setProgress("downloading", calcDownloadPercent(totalNow, *estimatedTotal), totalNow, *estimatedTotal, filename, "已下载 "+filename)
	return written, nil
}

func calcDownloadPercent(downloaded, total int64) int {
	if total <= 0 {
		return 0
	}
	pct := int((downloaded * 98) / total)
	return min(max(pct, 0), 98)
}

func (g *GuardManager) setProgress(state string, pct int, downloaded, total int64, file, msg string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.downloadState == "idle" {
		return
	}
	g.downloadState = state
	g.progress = &GuardDownloadProgress{
		Percent:         pct,
		DownloadedBytes: downloaded,
		TotalBytes:      total,
		CurrentFile:     file,
		StageMessage:    msg,
	}
}

func (g *GuardManager) failDownload(err error) {
	g.mu.Lock()
	g.downloadState = "error"
	g.downloadErr = err.Error()
	if g.progress != nil {
		g.progress.StageMessage = err.Error()
	}
	g.mu.Unlock()
	g.logf("warn", "astrlink-guard model download failed: %v", err)
}

func (g *GuardManager) cleanupTempFiles() {
	entries, err := os.ReadDir(g.int8Dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.Contains(entry.Name(), ".tmp-") {
			_ = os.Remove(filepath.Join(g.int8Dir, entry.Name()))
		}
	}
}

func (g *GuardManager) venvPythonPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(g.modelsRoot, ".venv", "Scripts", "python.exe")
	}
	return filepath.Join(g.modelsRoot, ".venv", "bin", "python3")
}

func (g *GuardManager) probeExistingPython(ctx context.Context) (string, string, error) {
	candidates := []string{g.venvPythonPath()}
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil {
			candidates = append(candidates, path)
		}
	}

	var usablePython string
	for _, py := range candidates {
		if py == "" {
			continue
		}
		if _, err := os.Stat(py); err != nil && filepath.IsAbs(py) {
			continue
		}
		verCmd := exec.CommandContext(ctx, py, "--version")
		if err := verCmd.Run(); err != nil {
			continue
		}
		if usablePython == "" {
			usablePython = py
		}
		impCmd := exec.CommandContext(ctx, py, "-c", "import numpy, onnxruntime, tokenizers")
		if err := impCmd.Run(); err == nil {
			return py, "Python 推理依赖已就绪 (" + filepath.Base(py) + ")", nil
		}
	}

	if usablePython == "" {
		return "", "未检测到 Python 3", errors.New("未检测到可用的 Python 3，请安装 python3 后重试")
	}
	return "", "检测到 Python，待安装 onnxruntime/tokenizers/numpy", nil
}

func (g *GuardManager) ensureRuntime(ctx context.Context) (string, error) {
	py, _, err := g.probeExistingPython(ctx)
	if err != nil {
		return "", err
	}
	if py != "" {
		return py, nil
	}

	basePython := ""
	for _, name := range []string{"python3", "python"} {
		if path, err := exec.LookPath(name); err == nil {
			verCmd := exec.CommandContext(ctx, path, "--version")
			if verCmd.Run() == nil {
				basePython = path
				break
			}
		}
	}
	if basePython == "" {
		return "", errors.New("未检测到可用的 Python 3，请安装 python3 后重试")
	}

	venvDir := filepath.Join(g.modelsRoot, ".venv")
	venvPy := g.venvPythonPath()
	if _, err := os.Stat(venvPy); errors.Is(err, fs.ErrNotExist) {
		g.setProgress("preparing", 99, 0, 0, "", "正在初始化独立 Python 推理环境...")
		venvCmd := exec.CommandContext(ctx, basePython, "-m", "venv", venvDir)
		if out, err := venvCmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("创建 Python 虚拟环境失败: %v (%s)", err, tailString(string(out), 300))
		}
	}

	g.setProgress("preparing", 99, 0, 0, "", "正在安装 onnxruntime / tokenizers / numpy...")
	pipCmd := exec.CommandContext(ctx, venvPy, "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "onnxruntime", "tokenizers", "numpy")
	if out, err := pipCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("安装本地推理依赖失败: %v (%s)", err, tailString(string(out), 400))
	}

	impCmd := exec.CommandContext(ctx, venvPy, "-c", "import numpy, onnxruntime, tokenizers")
	if out, err := impCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("推理依赖校验失败: %v (%s)", err, tailString(string(out), 300))
	}
	return venvPy, nil
}

func (g *GuardManager) startWorkerLocked() {
	g.stopWorkerLocked()

	g.workerSeq++
	seq := g.workerSeq
	ctx, cancel := context.WithCancel(g.rootCtx)
	done := make(chan struct{})
	g.workerCancel = cancel
	g.workerDone = done
	g.workerState = "starting"
	g.workerEndpoint = ""
	g.workerError = ""

	go g.runWorker(ctx, seq, done)
}

func (g *GuardManager) stopWorkerLocked() {
	cancel := g.workerCancel
	done := g.workerDone
	g.workerCancel = nil
	g.workerDone = nil
	g.workerEndpoint = ""

	if cancel == nil {
		return
	}
	cancel()
	g.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	g.mu.Lock()
}

func (g *GuardManager) runWorker(ctx context.Context, seq uint64, done chan struct{}) {
	defer func() {
		g.mu.Lock()
		if g.workerSeq == seq {
			g.workerCancel = nil
			if g.workerDone == done {
				g.workerDone = nil
			}
		}
		g.mu.Unlock()
		close(done)
	}()

	if g.startWorkerFn != nil {
		endpoint, waitFn, err := g.startWorkerFn(ctx, g.modelsRoot)
		if err != nil {
			g.markWorkerError(seq, err)
			return
		}
		g.markWorkerRunning(seq, endpoint)
		if waitFn != nil {
			waitErr := waitFn()
			if ctx.Err() == nil && waitErr != nil {
				g.markWorkerError(seq, waitErr)
				return
			}
		} else {
			<-ctx.Done()
		}
		g.markWorkerStopped(seq)
		return
	}

	runtimeFn := g.ensureRuntime
	if g.ensureRuntimeFn != nil {
		runtimeFn = g.ensureRuntimeFn
	}
	pyPath, err := runtimeFn(ctx)
	if err != nil {
		if ctx.Err() == nil {
			g.markWorkerError(seq, err)
		}
		return
	}

	if err := os.MkdirAll(g.modelsRoot, 0o755); err != nil {
		g.markWorkerError(seq, err)
		return
	}
	workerPy := filepath.Join(g.modelsRoot, "worker.py")
	if err := writeAtomic(workerPy, embeddedGuardWorkerPy); err != nil {
		g.markWorkerError(seq, fmt.Errorf("写入 worker 脚本失败: %w", err))
		return
	}

	port, err := allocateLoopbackPort()
	if err != nil {
		g.markWorkerError(seq, fmt.Errorf("分配本地端口失败: %w", err))
		return
	}

	cmd := exec.CommandContext(
		ctx,
		pyPath,
		workerPy,
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--variant", guardModelVariant,
		"--model-dir", g.modelsRoot,
	)
	cmd.WaitDelay = 2 * time.Second
	var stderrBuf boundedTailBuffer
	cmd.Stdout = &stderrBuf
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		g.markWorkerError(seq, fmt.Errorf("启动 AstrLink Guard 进程失败: %w", err))
		return
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	endpoint := fmt.Sprintf("http://127.0.0.1:%d/detect", port)
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/health", port)
	probeClient := &http.Client{Timeout: 800 * time.Millisecond}

	deadline := time.NewTimer(45 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

readyLoop:
	for {
		if probeHealthOnce(ctx, probeClient, healthURL) {
			break readyLoop
		}
		select {
		case waitErr := <-waitCh:
			if ctx.Err() != nil {
				g.markWorkerStopped(seq)
				return
			}
			msg := strings.TrimSpace(stderrBuf.String())
			if msg != "" {
				g.markWorkerError(seq, fmt.Errorf("AstrLink Guard 提前退出: %v (%s)", waitErr, msg))
			} else {
				g.markWorkerError(seq, fmt.Errorf("AstrLink Guard 提前退出: %v", waitErr))
			}
			return
		case <-ctx.Done():
			<-waitCh
			g.markWorkerStopped(seq)
			return
		case <-deadline.C:
			g.markWorkerError(seq, errors.New("AstrLink Guard 启动超时"))
			return
		case <-ticker.C:
		}
	}

	g.markWorkerRunning(seq, endpoint)
	g.logf("info", "astrlink-guard worker started on %s", endpoint)

	waitErr := <-waitCh
	if ctx.Err() != nil {
		g.markWorkerStopped(seq)
		return
	}
	msg := strings.TrimSpace(stderrBuf.String())
	if waitErr != nil || msg != "" {
		g.markWorkerError(seq, fmt.Errorf("AstrLink Guard 意外退出: %v (%s)", waitErr, msg))
		return
	}
	g.markWorkerStopped(seq)
}

func (g *GuardManager) markWorkerRunning(seq uint64, endpoint string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.workerSeq != seq {
		return
	}
	g.runtimeChecked = true
	g.runtimeReady = true
	g.workerState = "running"
	g.workerEndpoint = endpoint
	g.workerError = ""
}

func (g *GuardManager) markWorkerStopped(seq uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.workerSeq != seq {
		return
	}
	if g.externalEndpoint == "" {
		g.workerState = "stopped"
	}
	g.workerEndpoint = ""
}

func (g *GuardManager) markWorkerError(seq uint64, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.workerSeq != seq {
		return
	}
	g.workerState = "error"
	g.workerEndpoint = ""
	g.workerError = err.Error()
	g.logf("warn", "astrlink-guard worker error: %v", err)
}

func (g *GuardManager) logf(level, format string, args ...any) {
	if g.logFn != nil {
		g.logFn(level, fmt.Sprintf(format, args...))
	}
}

func probeHealthOnce(ctx context.Context, client *http.Client, healthURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected listener address")
	}
	return addr.Port, nil
}

func parseChecksumsJSON(data []byte) map[string]string {
	out := make(map[string]string)
	var raw any
	if err := json.Unmarshal(data, &raw); err != nil {
		return out
	}
	collectChecksums(raw, "", out)
	return out
}

func collectChecksums(node any, keyHint string, out map[string]string) {
	switch v := node.(type) {
	case map[string]any:
		if sha, ok := v["sha256"].(string); ok && isHex64(sha) && keyHint != "" {
			out[filepath.Base(keyHint)] = strings.ToLower(sha)
		}
		for k, child := range v {
			collectChecksums(child, k, out)
		}
	case string:
		if isHex64(v) && keyHint != "" {
			out[filepath.Base(keyHint)] = strings.ToLower(v)
		}
	}
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func tailString(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxLen {
		return trimmed
	}
	return "..." + trimmed[len(trimmed)-maxLen:]
}

type boundedTailBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	const capBytes = 4096
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= capBytes {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-capBytes:])
		return len(p), nil
	}
	if b.buf.Len()+len(p) > capBytes {
		cur := b.buf.Bytes()
		drop := b.buf.Len() + len(p) - capBytes
		rem := append([]byte(nil), cur[drop:]...)
		b.buf.Reset()
		_, _ = b.buf.Write(rem)
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
