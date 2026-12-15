<div align="center">

# CPA Masking (`cpa-masking`)

[中文](./README.md) | [English](./README.en.md)

</div>

A reversible privacy masking and original-value restoration plugin for [CLIProxyAPI (CPA)](https://github.com/router-for-me/CLIProxyAPI), modeled after the local masking mechanism in **Magpie**. The plugin ID, dynamic library basename, and CPA configuration key are all `cpa-masking`.

Before a request reaches an upstream, secrets, personal information, and custom sensitive words are replaced with deterministic placeholders; placeholders in model replies are restored to their originals before reaching the client, covering both non-streaming JSON and streaming SSE. Originals are never written to logs; mappings and hit history live in the plugin data directory so restoration survives restarts and can be cleared from the panel at any time.

---

## Navigation

- [Overview](#overview)
- [Workflow](#workflow)
- [Build and Installation](#build-and-installation)
- [Plugin Store Source](#plugin-store-source)
- [Configuration](#configuration)
- [Control Panel](#control-panel)
- [AstrLink Guard Entity Detection](#astrlink-guard-entity-detection)
- [Local Development](#local-development)
- [License](#license)

---

## Overview

- **Embedded Official Gitleaks Rules (220+)**: Cloud-provider and SaaS credential rules are embedded at compile time with Aho-Corasick keyword pre-filtering, Shannon entropy validation, capture-group extraction, and global/rule-level allowlists; external `gitleaks_toml` and a sidecar `rules/gitleaks.toml` are supported, and the panel can pull the latest GitHub rules and hot-reload them in one click.
- **PII & Custom Rules**: Built-in detection for emails, mainland China phone numbers (with order/trace context exclusion), checksum-verified CN ID cards, Luhn-verified bank cards, US SSN, URL basic-auth passwords, and optional public IPv4; custom sensitive words, prefix/regex rules, and exact-match allowlists are supported.
- **Deterministic Placeholders**: HMAC-SHA256 `{{TYPE_xxxxxxxx}}` placeholders keep the same sensitive value stable across later turns and process restarts without breaking the model's prompt cache; the mapping document stays in the plugin data directory and can be cleared at any time.
- **Complete Response Restoration**: Handles both non-streaming JSON and streaming SSE, reassembles placeholders split across chunks, and tolerates minor whitespace or case rewrites; supports OpenAI Chat / Responses, Claude Messages, and Gemini / Gemini CLI, while skipping signed Thinking and `thought: true` blocks.
- **In-Process AstrLink Guard (Go INT8)**: Runs the `QuantumNous/astrlink-guard` INT8 model for names, addresses, accounts, birth dates, and related entities. Download and checksum-verify the model from the panel before enabling; requests fail open when the model is unavailable.
- **Three Action Policies**: Mask (`mask`), warn only (`warn`), or strict block (`block`), with per-model and per-format skip lists.
- **CPAMC-Aligned Control Panel**: Reads the Management Key from the CPA Management Center's same-origin cache, follows host themes (warm white / pure white / dark), and exposes every switch, word list, allowlist, custom rule, and Guard parameter for persistent visual editing, together with Magpie-style live preview, hit history, and statistics.
- **Minimal Host Configuration**: The host `config.yaml` only needs `enabled`; business settings live in the plugin's own `data/cpa-masking/config.json`.

---

## Workflow

```text
Client request
  │
  ▼
CLIProxyAPI host
  │
  ├─► [request.intercept_before]
  │     ├─ skip_models / skip_formats hit ──► pass through untouched
  │     └─ Gitleaks + PII + custom rules + AstrLink Guard
  │          ├─ mask: replace with {{TYPE_xxxxxxxx}}, store the original in the in-process Vault
  │          ├─ warn: record the hit, pass the original through
  │          └─ block: terminate the request before any upstream call
  │
  ├─► Upstream model only ever sees placeholders
  │
  ├─► [response.intercept_after / response.intercept_stream_chunk]
  │     └─ restore placeholders from the Vault (including cross-chunk splits and minor rewrites)
  │
  └─► [management_api]
        ├─ Control panel: configuration / live preview / history / statistics / rule sync
        └─ Data documents: config.json / history.json / stats.json
```

---

## Build and Installation

The plugin runs as a CGO dynamic library. CPA derives the plugin ID from the dynamic library filename, so the filename must stay `cpa-masking.<ext>`.

### Local Compilation

Requires Go `1.24.3`, Git, and a platform C compiler (GCC on Linux, Apple Clang on macOS, MinGW GCC on Windows):

```bash
go run ./cmd/project bootstrap   # install fixed quality tools and configure git hooks
go run ./cmd/project build       # write out/bin/cpa-masking.<ext>
go run ./cmd/project package     # write out/dist/cpa-masking_<VERSION>_<goos>_<goarch>.zip and .sha256
```

### Deploying to CPA

Place the dynamic library in one of CLIProxyAPI's plugin discovery directories:

- `plugins/<GOOS>/<GOARCH>/cpa-masking.<ext>`
- `plugins/<GOOS>/<GOARCH>-<variant>/cpa-masking.<ext>`
- `plugins/cpa-masking.<ext>`

Dynamic library extensions per operating system:

- **Linux / FreeBSD**: `.so`
- **macOS**: `.dylib`
- **Windows**: `.dll`

---

## Plugin Store Source

To install the plugin from the CPA Plugin Store in one click, add the source to CPA's `config.yaml`:

```yaml
plugins:
  enabled: true
  store-sources:
    - "https://raw.githubusercontent.com/ygq-future/cpa-masking/main/registry.json"
```

> **Notes**:
> - Use the raw file URL, not a GitHub `/blob/` browser URL.
> - The repository's `registry.json` does not declare a `version`, so the host always reads the latest GitHub Release and releases need no registry change.
> - After saving `config.yaml`, restart CPA or reload the configuration in the management center; the store then installs the artifact matching the current platform and architecture.

---

## Configuration

### CPA Host Configuration (`config.yaml`)

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    cpa-masking:
      enabled: true
      # data_dir: "data/cpa-masking" # optional plugin data directory
```

| Host field | Default | Required | Description |
| :--- | :--- | :--- | :--- |
| **`enabled`** | `true` | Yes | Global plugin switch. |
| **`data_dir`** | `data/cpa-masking` | No | Plugin data directory; `state_path` is also accepted, using its parent directory. |

### Plugin Data

Business settings and runtime data live in the plugin data directory and are written atomically via `*.tmp` + `os.Rename`:

| File | Contents |
| :--- | :--- |
| `config.json` | Every policy setting maintained by the panel and APIs, plus the local key used to derive stable placeholders. |
| `history.json` | Deduplicated placeholder mappings and hit history (capped at 1 MiB), used to restore mappings at startup. |
| `stats.json` | Request, masked-value, and restored-placeholder counters plus recent events. |

Deleting these files resets the plugin state; the panel also offers separate actions to clear history, clear the Vault, and reset statistics.

---

## Control Panel

The plugin registers static resources and management routes through `management.register`. The management center sidebar entry is **"隐私脱敏"**, and the same-origin page is served at `GET /v0/resource/plugins/cpa-masking/panel`.

Panel capabilities:

- Reads the Management Key automatically from the CPA Management Center's same-origin cache (`cli-proxy-auth`, `enc::v2` / `enc::v1`), with no separate login; follows the host's warm white, pure white, and dark themes.
- Visual configuration for every policy: masking switches, action policy, word lists, allowlists, skipped models/formats, custom rules, and AstrLink Guard parameters, all applied immediately after saving.
- Magpie-style "try it" live preview: paste a sample to inspect masked output, placeholder highlighting, and restoration without polluting the live conversation mapping pool.
- Hit history, storage usage, rule source, and statistics, plus one-click synchronization of the official Gitleaks rules.

Management APIs require `Authorization: Bearer <management_key>` or `X-Management-Key: <management_key>`:

| Method | Path suffix after `/v0/management/plugins/cpa-masking` | Description |
| :--- | :--- | :--- |
| **`GET`** | `/status` | Plugin version, ABI/schema versions, data directory, rule source, and Vault entry count |
| **`GET`** | `/dashboard` | Aggregated panel data: configuration, fields, history, statistics, Guard status, and storage |
| **`GET`** | `/settings` | Read the current configuration and its configurable fields |
| **`PUT`** | `/settings` | Save configuration and hot-reload it immediately |
| **`POST`** | `/preview` | Run masking and restoration previews over supplied text |
| **`GET`** | `/history` | Query deduplicated hit history |
| **`POST`** | `/history/clear` | Clear hit history |
| **`GET`** | `/guard/status` | Read AstrLink Guard runtime status |
| **`POST`** | `/guard/download` | Download and verify the model files |
| **`POST`** | `/guard/health` | Read in-process Guard health |
| **`POST`** | `/rules/sync` | Sync the latest Gitleaks rules from GitHub and hot-reload them |
| **`POST`** | `/stats/reset` | Reset statistics counters |
| **`POST`** | `/vault/clear` | Clear the in-memory Vault and persisted mappings |

---

## AstrLink Guard Entity Detection

Open the **"规则与策略配置 -> AstrLink Guard 实体识别"** card in the control panel, click **"下载模型"**, wait for verification, then enable the switch and save. The `QuantumNous/astrlink-guard` INT8 model lives under the plugin data directory's `guard/` folder and runs inference in pure Go inside the CPA process:

- Model files are verified with SHA-256; enabling is blocked until the download is complete and valid, and requests fail open when the download fails or the model is not ready.
- Inference is pure Go and supports Windows, macOS, and Linux on amd64/arm64.
- Optionally configure an external model request URL (`astrlink_guard.endpoint`) in the panel to call an external HTTP service (`POST /detect` and `GET /health`) without downloading local model files.

---

## Local Development

```bash
go run ./cmd/project quality     # tools / version / format / modules / vet / lsp / lint / build / test
go run ./cmd/project test        # unit tests plus real dlopen / LoadLibraryA ABI probes
go run ./cmd/project update-rules # sync the latest Gitleaks rules
```

Engineering rules, the test strategy, and the multi-platform CI/release flow are documented in the [development guide](docs/development.md) and [AGENTS.md](AGENTS.md). The release pipeline runs static gates, native tests, and packaging for seven platforms (including FreeBSD amd64) on a `v<VERSION>` tag, then publishes a GitHub Release with `checksums.txt`.

---

## License

This project is released under the MIT License. See [LICENSE](./LICENSE).
