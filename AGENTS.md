# AGENTS.md

`cpa-masking` 是基于 Go/CGO 实现的 CLIProxyAPI（CPA）可逆隐私脱敏与原样还原原生动态库插件。应用版本以根 `VERSION` 为唯一来源；原生 ABI（1）与 JSON schema（6）为独立版本域。

## 项目入口

- 安装工具链与 hooks：`go run ./cmd/project bootstrap`
- 构建本机动态库：`go run ./cmd/project build`
- 运行测试与 ABI 探针：`go run ./cmd/project test`
- 完整质量门禁：`go run ./cmd/project quality`
- 本机发布打包：`go run ./cmd/project package`
- 同步最新 Gitleaks 规则：`go run ./cmd/project update-rules`

## 目录与工程约束

- 根 Markdown 仅保留 `README.md`、`README.en.md` 与 `AGENTS.md`；两者章节结构保持 1:1 对齐。开发文档统一置于 `docs/`，版本发布说明位于 `.github/release-notes/`。
- 所有构建产物、工具安装、缓存、临时文件与日志统一写入被 `.gitignore` 忽略的 `out/` 目录，不得在根目录或子包生成 `dist/`、`build/`、`target/`、`bin/`。
- `cmd/cpa-masking/` 为原生 CGO 入口与 C 缓冲区边界；`internal/plugin/` 处理 CPA RPC 协议、生命周期与管理路由注册；`internal/masking/` 负责 Gitleaks/PII 脱敏、确定性占位符 Vault、流式 SSE 还原、AstrLink Guard 集成与 CPAMC 风格 Web 控制面板。
- `cmd/project/` 使用纯 Go 标准库编排工具安装、质量门禁、构建、打包与 Conventional Commit 校验。
- 控制面板（`internal/masking/assets/panel.html`）必须保持单文件自包含、零外部脚本依赖，并优先从 CPA 管理中心同源存储自动获取 Management Key，不得阻止已登录管理员直接进入面板。
- 严禁记录原始密钥、完整凭证或敏感请求原文到日志或统计元数据中。

## 完成门禁

- 变更完成后必须运行一次完整 `go run ./cmd/project quality`（覆盖 `tools`、`version`、`format`、`modules`、`vet`、`lsp`、`lint`、`build`、`test`），其中 `gopls check -severity=hint` 与 `.golangci.yml` 的任何告警或提示均视为阻断项。
- 提交信息遵循 Conventional Commits（`feat:` / `fix:` / `docs:` / `refactor:` / `chore:` 等）。
