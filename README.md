<div align="center">

# CPA Masking (`cpa-masking`)

[中文](./README.md) | [English](./README.en.md)

</div>

适用于 [CLIProxyAPI (CPA)](https://github.com/router-for-me/CLIProxyAPI) 的可逆隐私脱敏与原样还原原生插件，脱敏思路对齐 **Magpie** 本地机制。插件 ID、动态库基础名与 CPA 配置键均为 `cpa-masking`。

请求进入上游前，密钥、个人信息与自定义敏感词被替换为确定性占位符；模型回复中的占位符在返回客户端前原样还原，覆盖非流式 JSON 与流式 SSE。原值不写入日志，映射与命中历史保存在插件数据目录，以便重启后继续还原，并可在面板中一键清空。

---

## 导航

- [功能概览](#功能概览)
- [工作流程](#工作流程)
- [构建与安装](#构建与安装)
- [插件商店来源](#插件商店来源)
- [配置说明](#配置说明)
- [控制面板](#控制面板)
- [AstrLink Guard 实体识别](#astrlink-guard-实体识别)
- [本地开发](#本地开发)
- [许可证](#许可证)

---

## 功能概览

- **内置官方 Gitleaks 规则库（220+）**：编译期内嵌主流云厂商与 SaaS 凭证规则，采用 Aho-Corasick 关键词预过滤、Shannon 熵校验、捕获组提取与全局/规则级白名单；支持加载外部 `gitleaks_toml` 或插件旁路 `rules/gitleaks.toml`，面板可一键拉取 GitHub 最新规则并热重载。
- **PII 与自定义规则**：内置邮箱、中国大陆手机号（排除订单/快递等上下文）、校验位验证的身份证、Luhn 校验银行卡、US SSN、URL Basic Auth 密码与可选公网 IPv4；支持自定义敏感词、前缀/正则规则与精确匹配白名单。
- **确定性占位符**：基于 HMAC-SHA256 生成 `{{TYPE_xxxxxxxx}}`，同一敏感值在后续轮次与进程重启后保持一致，不破坏大模型 Prompt Cache；映射文档留存于插件数据目录，可随时清空。
- **完整响应还原**：同时处理非流式 JSON 与流式 SSE，自动拼接跨 chunk 截断的占位符并容忍模型轻微空格/大小写改写；支持 OpenAI Chat / Responses、Claude Messages、Gemini / Gemini CLI，自动跳过带签名的 Thinking 与 `thought: true` 块。
- **进程内 AstrLink Guard（Go INT8）**：运行 `QuantumNous/astrlink-guard` INT8 模型，识别人名、地址、账号、出生日期等实体；在面板手动下载并校验模型后启用；模型不可用时 Fail-Open 放行。
- **三档处置策略**：脱敏（`mask`）、仅告警（`warn`）与严格拦截（`block`），并可按模型与请求格式跳过脱敏。
- **请求记录**：按单次脱敏请求展示 CPA `usage.handle` 上报的输入/输出 Token、本次脱敏的原文与占位符、AstrLink Guard 是否调用及推理耗时、从进入脱敏到还原完成的总耗时与请求终态；无脱敏请求不记录，持久化至 `history.json` 供重启后展示与映射恢复。
- **CPAMC 对齐控制面板**：自动读取 CPA 管理中心同源缓存中的 Management Key，跟随宿主「暖白 / 纯白 / 暗色」主题；全部开关、词表、白名单、自定义规则与 Guard 参数可视化配置并持久化；内置 Magpie 风格实时预览、请求记录与统计。
- **宿主配置极简无扰**：宿主 `config.yaml` 仅需承载 `enabled`，业务设置统一保存在插件自己的 `data/cpa-masking/config.json`。

---

## 工作流程

```text
客户端请求
  │
  ▼
CLIProxyAPI 宿主
  │
  ├─► [request.intercept_before]
  │     ├─ 命中 skip_models / skip_formats ──► 原样放行
  │     └─ Gitleaks + PII + 自定义规则 + AstrLink Guard
  │          ├─ mask：替换为 {{TYPE_xxxxxxxx}}，原值写入进程内 Vault
  │          ├─ warn：仅记录命中，原文放行
  │          └─ block：直接终止请求，不进入上游
  │
  ├─► 上游模型只看到占位符
  │
  ├─► [response.intercept_after / response.intercept_stream_chunk]
  │     └─ 从 Vault 还原占位符（含跨 chunk 截断与轻微改写）
  │
  ├─► [request.complete / usage.handle]
  │     └─ 汇总请求总耗时、Token 用量与终态
  │
  └─► [management_api]
        ├─ 控制面板：配置 / 实时预览 / 请求记录 / 统计 / 规则同步
        └─ 数据文档：config.json / history.json / stats.json
```

---

## 构建与安装

插件以 CGO 动态库形式运行，宿主从动态库文件名去掉扩展名得到插件 ID，因此文件名必须保持为 `cpa-masking.<ext>`。

### 本地编译

需要 Go `1.24.3`、Git 与可用的 C 编译器（Linux 使用 GCC，macOS 使用 Apple Clang，Windows 使用 MinGW GCC）：

```bash
go run ./cmd/project bootstrap   # 安装固定版本质量工具并配置 git hooks
go run ./cmd/project build       # 生成 out/bin/cpa-masking.<ext>
go run ./cmd/project package     # 生成 out/dist/cpa-masking_<VERSION>_<goos>_<goarch>.zip 与 .sha256
```

### 部署到 CPA

将动态库放入 CLIProxyAPI 的插件发现目录之一：

- `plugins/<GOOS>/<GOARCH>/cpa-masking.<ext>`
- `plugins/<GOOS>/<GOARCH>-<variant>/cpa-masking.<ext>`
- `plugins/cpa-masking.<ext>`

各操作系统对应动态库扩展名：

- **Linux / FreeBSD**：`.so`
- **macOS**：`.dylib`
- **Windows**：`.dll`

---

## 插件商店来源

如需通过 CPA 插件商店（Plugin Store）一键安装本插件，可在 CPA 的 `config.yaml` 中添加来源：

```yaml
plugins:
  enabled: true
  store-sources:
    - "https://raw.githubusercontent.com/ygq-future/cpa-masking/main/registry.json"
```

> **注意**：
> - 必须使用 raw 原始文件地址，不要使用包含 `/blob/` 的 GitHub 网页浏览地址。
> - 仓库内的 `registry.json` 不声明 `version`，宿主始终读取 GitHub 最新 Release，升级版本无需改动注册表。
> - 保存 `config.yaml` 后，重启 CPA 或在管理端重新加载配置，即可在插件商店列表中一键安装并自动识别平台架构产物。

---

## 配置说明

### CPA 宿主配置 (`config.yaml`)

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    cpa-masking:
      enabled: true
      # data_dir: "data/cpa-masking" # 可选，插件数据目录
```

| 宿主字段 | 默认值 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| **`enabled`** | `true` | 是 | 插件全局启用开关。 |
| **`data_dir`** | `data/cpa-masking` | 否 | 插件数据目录；兼容通过 `state_path` 指定文件路径并取其所在目录。 |

### 插件数据

业务设置与运行时数据统一保存在插件数据目录，全部走 `*.tmp` + `os.Rename` 原子替换：

| 文件 | 内容 |
| :--- | :--- |
| `config.json` | 面板与接口维护的全部策略设置，以及用于生成稳定占位符的本地密钥。 |
| `history.json` | 最近 500 条脱敏请求记录（受 1 MiB 上限裁剪，含 Token、Guard、总耗时、脱敏原文与占位符），启动时用于展示与恢复映射；旧版去重格式在启动时迁移为内存映射并重写为请求记录格式。 |
| `stats.json` | 请求数、脱敏数、还原数与按类型/来源统计；不保存请求记录。 |

删除上述文件即可重置插件状态；面板也提供清空请求记录、清空 Vault 与重置统计的独立操作。

---

## 控制面板

插件通过 `management.register` 注册静态资源与动态管理路由。管理中心侧边栏入口为 **「隐私脱敏」**，同源访问地址为 `GET /v0/resource/plugins/cpa-masking/panel`。

面板特性：

- 自动从 CPA 管理中心同源缓存（`cli-proxy-auth`、`enc::v2` / `enc::v1`）读取 Management Key，无需重复登录；主题跟随宿主的暖白、纯白与暗色配色。
- 全部策略可视化配置：脱敏开关、处置策略、词表、白名单、跳过模型/协议、自定义规则与 AstrLink Guard 参数，保存后立即生效。
- Magpie 风格「试一试」实时预览：粘贴样本即可查看脱敏结果、占位符高亮与原样还原，不污染线上对话映射池。
- 请求记录（单次请求的输入/输出 Token、脱敏原文与占位符、Guard 是否调用及推理耗时、请求总耗时与终态）、存储占用、规则来源与统计概览；支持一键同步官方 Gitleaks 规则。

管理 API 均需携带 `Authorization: Bearer <management_key>` 或 `X-Management-Key: <management_key>`：

| 请求方法 | 路由路径（`/v0/management/plugins/cpa-masking` 之后） | 说明 |
| :--- | :--- | :--- |
| **`GET`** | `/status` | 插件版本、ABI/Schema 版本、数据目录、规则来源与 Vault 条目数 |
| **`GET`** | `/dashboard` | 面板聚合数据：配置、字段、统计（含请求记录）、Guard 状态与存储概览 |
| **`GET`** | `/settings` | 读取当前配置与可选字段 |
| **`PUT`** | `/settings` | 保存配置并立即热重载 |
| **`POST`** | `/preview` | 对给定文本执行脱敏预览与还原预览 |
| **`GET`** | `/history` | 分页查询持久化请求记录（`limit`、`offset`、`q`，返回 `requests`、`total`、`has_more`） |
| **`POST`** | `/history/clear` | 清空持久化请求记录并重写 `history.json` |
| **`GET`** | `/guard/status` | 读取 AstrLink Guard 运行状态 |
| **`POST`** | `/guard/download` | 手动下载并校验模型文件 |
| **`POST`** | `/guard/health` | 测试当前或指定外部 Guard 地址（可传 `{"endpoint":"..."}`，无需先保存） |
| **`POST`** | `/rules/sync` | 从 GitHub 同步最新 Gitleaks 规则并热重载 |
| **`POST`** | `/stats/reset` | 重置统计计数 |
| **`POST`** | `/vault/clear` | 清空内存 Vault 与持久化映射 |

---

## AstrLink Guard 实体识别

在控制面板的 **「规则与策略配置 -> AstrLink Guard 实体识别」** 卡片中点击 **「下载模型」**，校验通过后开启开关并保存。模型保存在插件数据目录的 `guard/` 下，由纯 Go 代码在 CPA 进程内直接推理：

- 模型文件使用 SHA-256 校验；未下载、下载不完整或校验未通过时无法启用，下载失败或模型未就绪时自动 Fail-Open 放行。
- 推理优先加载 ONNX Runtime 动态库（`libonnxruntime.so` / `onnxruntime.dll` / `libonnxruntime.dylib`，可放模型目录或设 `CPA_MASKING_ORT_LIBRARY`），不可用时回退纯 Go INT8 实现；支持 Windows、macOS 与 Linux 的 amd64/arm64，`CPA_MASKING_ORT_DISABLE=1` 可强制 Go，`CPA_MASKING_ORT_THREADS` 可限制线程数。Guard 仅扫描消息内容字段（`messages` / `input` / `contents`）并在 `before-auth` 阶段全量扫描，已被正则完整覆盖的字段跳过，`after-auth` 复用结果不重复推理；系统提示、工具定义等非消息字段仅走正则。
- 面板提供「使用外部 AstrLink Guard 服务」开关（`astrlink_guard.external_enabled`）与「外部模型请求地址」（`astrlink_guard.endpoint`）：地址可随时填写并保存，是否请求外部 HTTP 服务由开关决定；关闭时使用内置模型。填写合法 URL 后可直接点击「测试连接」验证，无需先保存。

---

## 本地开发

```bash
go run ./cmd/project quality     # tools / version / format / modules / vet / lsp / lint / build / test
go run ./cmd/project test        # 单元测试与真实 dlopen / LoadLibraryA ABI 探针
go run ./cmd/project update-rules # 同步最新 Gitleaks 规则
```

工程规范、测试策略与多平台 CI/Release 流程见 [开发指南](docs/development.md) 与 [AGENTS.md](AGENTS.md)。发布流水线在 `v<VERSION>` 标签上执行静态门禁、原生测试与七平台打包（含 FreeBSD amd64），并发布带 `checksums.txt` 的 GitHub Release。

---

## 许可证

本项目使用 MIT License，详见 [LICENSE](./LICENSE)。
