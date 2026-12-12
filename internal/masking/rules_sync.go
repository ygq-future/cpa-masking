package masking

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	gitleaksSyncURL      = "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml"
	gitleaksSyncMaxBytes = 8 << 20
)

var gitleaksSyncClient = &http.Client{Timeout: 30 * time.Second}

// RuleSyncResult reports a completed Gitleaks rule download and hot reload.
type RuleSyncResult struct {
	RuleCount int       `json:"rule_count"`
	Source    string    `json:"source"`
	Bytes     int       `json:"bytes"`
	URL       string    `json:"url"`
	SyncedAt  time.Time `json:"synced_at"`
}

// SyncGitleaksRules downloads the latest official Gitleaks TOML, validates it,
// stores it in the plugin data directory, and hot-reloads the rule engine.
func (s *Service) SyncGitleaksRules(ctx context.Context, sourceURL string) (RuleSyncResult, error) {
	if cfg := s.Config(); strings.TrimSpace(cfg.GitleaksTOML) != "" {
		return RuleSyncResult{}, fmt.Errorf("外部 Gitleaks 规则路径已配置，请先清空该路径再同步")
	}
	dataDir := strings.TrimSpace(s.DataDir())
	if dataDir == "" {
		return RuleSyncResult{}, fmt.Errorf("插件数据目录未配置")
	}
	target := strings.TrimSpace(sourceURL)
	if target == "" {
		target = gitleaksSyncURL
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return RuleSyncResult{}, err
	}
	req.Header.Set("User-Agent", "cpa-masking/rules-sync")
	resp, err := gitleaksSyncClient.Do(req)
	if err != nil {
		return RuleSyncResult{}, fmt.Errorf("下载规则失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return RuleSyncResult{}, fmt.Errorf("下载规则失败: HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, gitleaksSyncMaxBytes+1))
	if err != nil {
		return RuleSyncResult{}, fmt.Errorf("读取规则失败: %w", err)
	}
	if len(data) > gitleaksSyncMaxBytes {
		return RuleSyncResult{}, fmt.Errorf("规则文件超过 %d MiB 限制", gitleaksSyncMaxBytes>>20)
	}
	eng, err := ParseGitleaksEngine(data)
	if err != nil {
		return RuleSyncResult{}, fmt.Errorf("规则校验失败: %w", err)
	}
	if eng.RuleCount() == 0 {
		return RuleSyncResult{}, fmt.Errorf("规则校验失败: 未解析到任何规则")
	}

	path := SyncedGitleaksPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return RuleSyncResult{}, fmt.Errorf("创建规则目录失败: %w", err)
	}
	if err := writeAtomic(path, data); err != nil {
		return RuleSyncResult{}, fmt.Errorf("写入规则失败: %w", err)
	}
	if err := s.ReconfigureWithDataDir(s.Config(), "", ""); err != nil {
		return RuleSyncResult{}, fmt.Errorf("重载规则失败: %w", err)
	}

	count, source := s.RuleInfo()
	return RuleSyncResult{
		RuleCount: count,
		Source:    source,
		Bytes:     len(data),
		URL:       target,
		SyncedAt:  time.Now().UTC(),
	}, nil
}
