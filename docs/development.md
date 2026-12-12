# 开发指南

## 工程命令

环境要求：Go **1.24.3**、Git 与可用的 C 编译器（启用 CGO：Linux 使用 GCC，macOS 使用 Apple Clang，Windows 使用 MinGW GCC）。

```sh
go run ./cmd/project bootstrap
go run ./cmd/project quality
go run ./cmd/project build
go run ./cmd/project test
go run ./cmd/project package
go run ./cmd/project update-rules
```

- `bootstrap`：在 `out/tools/bin/` 安装固定版本的 `gopls`（`v0.20.0`）与 `golangci-lint`（`v2.1.6`），并将本地 Git hooks 配置为 `.githooks`。
- `quality`：依次执行 `tools`、`version`、`format`、`modules`、`vet`、`lsp`、`lint`、`build`、`test`。任意编译警告、lint 报错或 `gopls` hint 均阻断通过。
- `build`：编译 CGO 动态库与生成头文件至 `out/bin/cpa-masking.<ext>`。
- `test`：编译动态库并运行全部单元测试（非 Windows 平台启用 `-race`）及真实 `dlopen` / `LoadLibraryA` C ABI 探针（`TestNativeABI`）。
- `package`：生成 `out/dist/cpa-masking_<VERSION>_<goos>_<goarch>.zip` 与 `.zip.sha256`，zip 根目录直接包含动态库文件以兼容 CPA Plugin Store；`registry.json` 不声明 `version`，宿主解析最新 Release。
- `update-rules`：从 `gitleaks/gitleaks` 同步最新的 `internal/masking/rules/gitleaks.toml`。

## 代码布局

| 位置 | 职责 |
| --- | --- |
| `cmd/cpa-masking/` | CGO 动态库入口、原生导出与 C 缓冲区所有权 |
| `internal/plugin/` | CPA ABI / JSON RPC 协议、生命周期与管理路由分派 |
| `internal/masking/` | Gitleaks 引擎、PII 规则、内存 Vault、SSE 还原、AstrLink Guard Go INT8 进程内推理、统计与管理面板 |
| `cmd/project/` | Go 标准库编写的构建、质量门禁、打包与提交检查工具 |
| `VERSION`、`version.go` | 产品版本唯一来源及 `//go:embed` 入口 |
| `.github/workflows/` | GitHub Actions 5 平台 CI（`ci.yml`）与 7 目标打包发布流水线（`release.yml`） |

## AstrLink Guard

- 进程内引擎是纯 Go 的 BERT 推理实现，使用 `QuantumNous/astrlink-guard` INT8 模型；模型文件由面板手动下载到 `data/cpa-masking/guard/model/`，使用固定 SHA-256 校验；下载完成且校验通过后才能启用。
- 推理代码位于 `internal/masking/guard/`，移植自 Magpie `internal/pii/guard`（Apache-2.0）；模型文件独立下载。
- 所有平台共用同一份 Go 实现；启动时若配置已启用但模型文件缺失，会记录警告并在面板显示“模型文件未下载”，不会加载模型。

## 质量与发布规范

1. 原生 ABI 版本为 `1`，RPC Schema 版本为 `6`，独立于产品版本 `VERSION`。
2. `release.yml` 在打 `v<VERSION>` 标签时触发，先在 5 个原生平台跑通 `lint-test`、`static-gate` 与 `commit-policy`，随后构建 7 个平台包（含 Zig 交叉编译 `windows/arm64` 与 FreeBSD amd64），校验 `checksums.txt` 后自动发布 GitHub Release。
3. 严禁将 `out/`、`auths/`、`plugins/`、凭证或日志写入发布包或提交历史。
