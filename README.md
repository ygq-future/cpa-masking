# CPA Masking (`cpa-masking`)

适用于 [CLIProxyAPI (CPA)](https://github.com/router-for-me/CLIProxyAPI) 的可逆隐私脱敏与原样还原原生插件：模仿 **Magpie** 本地脱敏机制，内置 **Gitleaks** 220+ 开源密钥规则库，支持可选 **AstrLink Guard** 本地小模型审查，并提供与 **CPA Management Center (CPAMC)** 视觉及交互规范完全对齐的 Web 控制面板。

## 核心特性

- **CPAMC 对齐的零门槛控制面板 (`/panel`)**：
  - 自动从 CPA 管理中心同源缓存（`cli-proxy-auth`、`enc::v2` / `enc::v1`）读取 Management Key，无需重复登录；自动同步宿主的「暖白 / 纯白 / 暗色」主题。
  - **全 UI 化配置**：所有开关、策略（替换 / 仅告警 / 严格拦截）、脱敏词、白名单、跳过模型/协议、自定义规则及 AstrLink Guard 参数均可在面板直接配置并同步持久化到 CPA `config.yaml`，告别繁琐的手写 YAML。
  - **Magpie 风格「试一试」实时预览**：直接在网页内粘贴样本测试脱敏效果、占位符高亮与原样还原结果，不污染线上对话映射池。
- **内置官方 Gitleaks 规则库 (`rules/gitleaks.toml`)**：
  - 编译期直接内嵌 220+ 条主流云厂商/SaaS/代码凭证规则，采用 Aho-Corasick 关键词预过滤 + Shannon 香农熵校验 + 全局/规则级白名单，精准提取密钥值并显著降低代码场景误报。
  - 同时支持通过界面或配置项加载外部 `gitleaks_toml` 或插件目录旁路 `rules/gitleaks.toml`。
- **Magpie 风格确定性占位符与原样还原**：
  - 使用 HMAC-SHA256 生成 `{{TYPE_xxxxxxxx}}` 占位符，同一敏感值在多轮对话中占位符保持一致，不破坏大模型 Prompt Cache；原值仅保存于本地内存，绝不落盘或打印日志。
  - 完整支持 OpenAI Chat / Responses、Claude Messages、Gemini / Gemini CLI，自动跳过带签名的 Thinking / `thought: true` 块。
  - 响应阶段同时覆盖非流式 JSON 与流式 SSE，自动拼接**跨 chunk 截断的占位符**与模型轻微空格/大小写改写。
- **可选 `astrlink_guard` 本地小模型审查**：
  - 可一键连接本地 `QuantumNous/astrlink-guard`（ONNX INT8/FP32/FP16）推理服务，识别自由文本中的人名、地址、账号、隐蔽密钥等正则难以覆盖的实体。

## 快速构建与质量验证

```bash
# 1. 初始化固定版本检查工具与 git hooks
go run ./cmd/project bootstrap

# 2. 运行完整质量门禁（format / modules / vet / gopls / golangci-lint / build / test+ABI探针）
go run ./cmd/project quality

# 3. 打包本机发布包（输出至 out/dist/）
go run ./cmd/project package
```

编译生成的动态库位于 `out/bin/cpa-masking.so`（macOS 为 `.dylib`，Windows 为 `.dll`）。

## 安装与使用

1. 将 `cpa-masking.so`（或 `.dylib` / `.dll`）放入 CLIProxyAPI 的 `plugins/` 目录。
2. 在 CPA 的 `config.yaml` 中启用插件加载开关（具体脱敏策略可直接启动后在 Web 面板中可视化修改）：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    cpa-masking:
      enabled: true
```

3. 启动 CPA 后，打开管理中心侧边栏的 **「隐私脱敏」** 菜单（或访问 `/v0/resource/plugins/cpa-masking/panel`）即可使用控制面板。

## 启用可选的 AstrLink Guard 本地小模型

项目内置了轻量级本地 ONNX 推理服务脚本 [`scripts/astrlink_guard_server.py`](scripts/astrlink_guard_server.py)，默认拉取并运行 `QuantumNous/astrlink-guard` 的 `int8` 模型：

```bash
pip install onnxruntime tokenizers huggingface_hub numpy
python3 scripts/astrlink_guard_server.py --host 127.0.0.1 --port 8765 --variant int8
```

启动后在控制面板的 **「规则与策略配置 -> AstrLink Guard 本地小模型」** 卡片中开启开关并点击「检测连接」即可。

## 开发与工作流

工程规范、测试策略及多平台 CI/Release 流程见 [开发指南](docs/development.md) 与 [AGENTS.md](AGENTS.md)。
