<div align="center">

<a href="https://barbarosydev.github.io/nightwatch-agent/">
  <img src="site/assets/img/logo.svg" alt="Nightwatch logo" width="56" height="56">
</a>

# Nightwatch

**Edge incidents, fixed on the edge — open-source, 100% offline AI on-call agent.**

[![Product Website](https://img.shields.io/badge/Website-barbarosydev.github.io-0A0F1E?style=for-the-badge)](https://barbarosydev.github.io/nightwatch-agent/)
[![Demo Video](https://img.shields.io/badge/Demo_Video-Watch_on_YouTube-FF0000?style=for-the-badge&logo=youtube&logoColor=white)](https://youtu.be/U0MDC8NO8RQ)
[![Hugging Face Models](https://img.shields.io/badge/Hugging_Face-4_Round_3_GGUFs-FFD21E?style=for-the-badge&logo=huggingface&logoColor=000)](https://huggingface.co/barbarosydev/nightwatch-r3-gguf)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)](LICENSE)

[![CI](https://img.shields.io/github/actions/workflow/status/barbarosydev/nightwatch-agent/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/barbarosydev/nightwatch-agent/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/barbarosydev/nightwatch-agent?label=release&color=F5B547)](https://github.com/barbarosydev/nightwatch-agent/releases/latest)
[![Go Version](https://img.shields.io/github/go-mod/go-version/barbarosydev/nightwatch-agent?logo=go&logoColor=white)](go.mod)
[![Platforms](https://img.shields.io/badge/platforms-macOS_arm64_%C2%B7_Linux_amd64%2Farm64-2E3B5E)](https://github.com/barbarosydev/nightwatch-agent/releases/latest)
[![Big Berlin Hack](https://img.shields.io/badge/Big_Berlin_Hack-distil_labs_%E2%80%9CGoing_Offline%E2%80%9D_track-6EE7B7)](#hackathon-origin)

**`97.5%` held-out accuracy** · **`203 ms` median latency** · **`610 MB – 3.46 GB` on-device** · **`0` unsafe actions past guardrails** · **`0 B` raw logs sent**

[Product Website](https://barbarosydev.github.io/nightwatch-agent/) · [Watch Demo Video](https://youtu.be/U0MDC8NO8RQ) · [Docs & Quickstart](https://barbarosydev.github.io/nightwatch-agent/docs/quickstart.html) · [Models on Hugging Face](https://huggingface.co/barbarosydev/nightwatch-r3-gguf) · [Engineering Blog](https://barbarosydev.github.io/nightwatch-agent/blog/)

</div>

---

<p align="center">
  <a href="https://barbarosydev.github.io/nightwatch-agent/">
    <img src="site/assets/img/console-preview.png" alt="Nightwatch local console at 127.0.0.1:8000 showing live station log stream, root-cause JSON tool call, deterministic guardrail checks, and AUTO/ASK/NEVER policy lanes" width="100%">
  </a>
</p>

<p align="center">
  <em>Built-in zero-CDN local console served at <code>http://127.0.0.1:8000</code> — <a href="https://youtu.be/U0MDC8NO8RQ">watch the walkthrough video</a> or <a href="https://barbarosydev.github.io/nightwatch-agent/">explore the interactive product page</a>.</em>
</p>

## Hackathon Origin

Nightwatch was built at **Big Berlin Hack** (November 2026) for the **distil labs "Going Offline"** track: build an AI agent that keeps working with the network unplugged. The answer is a single Go binary that ships with:

- **Four task-specific models** distilled with distil labs from Gemma 4 and Qwen (`36` seed examples grown to `1,513` verified rows, `$7.28` total spend). Even the smallest, at `610 MB`, beats an untuned Gemma 4 12B, a model `20×` its size, on a locked 40-incident held-out exam.
- **A fail-closed safety pipeline** (schema checks, grounding, policy lanes, 2FA approvals) so the model can never do more than `policy.yaml` allows.
- **A production-shaped delivery path:** checksum-verified releases for macOS and Linux, models on Hugging Face, Aikido and gitleaks security gates on every PR, SHA-pinned GitHub Actions, plus a [product site, docs and engineering blog](https://barbarosydev.github.io/nightwatch-agent/).

## Why Nightwatch?

When a spool disk fills up at 2:14 AM on a remote depot, factory floor, or vehicle bay, conventional alerting wakes an engineer for twenty follow-on errors — while cloud AI SRE tools need internet access and ship sensitive logs (VINs, emails, internal IPs, tokens) off-site.

Nightwatch runs **directly on the machine it watches**:

- **Root cause, not the last red line:** A distilled local specialist in Ollama reads noisy 5–15 line log bursts (cascades, German syslog, JSON, CEF, prompt-injection attempts) and emits **one** structured tool call in ~200 ms.
- **Deterministic safety net:** Strict 6-tool JSON schema, lexical grounding against the log window, shell-metacharacter blocking, and zero retries. Any violation fails closed to `escalate`.
- **Three clear policy lanes (`~/.nightwatch/policy.yaml`):** `AUTO` runs routine fixes (simulated in v1.x), `ASK` holds risky actions behind a one-time Vonage Verify v2 SMS/Voice 2FA code, and `NEVER` blocks protected targets (`sshd`, `systemd`, `kernel`, `/`, `/etc`) and pages a human.
- **Embedded ClickHouse (`chDB`) audit trail:** Monthly partitioned tables, 90-day hourly `AggregatingMergeTree` rollups, SHA-256 hash-chained records (`nightwatch audit verify`), CSV exports, and read-only SQL — with no external database server.
- **Zero raw log egress:** Inference is loopback-locked (`127.0.0.1:11434`). Optional Vonage SMS/Voice paging uses fixed `<=160`-char GSM-7 templates carrying zero log text and zero PII.

```mermaid
flowchart LR
  Logs["Station Logs\n(file / journalctl / simulator)"] --> Model["Local Ollama Specialist\n(127.0.0.1 · temp=0 · ~203 ms)"]
  Model --> Guard["Deterministic Guardrails\n(schema · grounding · no shell chars)"]
  Guard --> Policy["policy.yaml Gate\nAUTO | ASK (2FA) | NEVER"]
  Policy --> CH["Embedded ClickHouse (chDB)\nSHA-256 chain · MV rollups · SQL"]
  Policy -. "Optional (0B raw logs)" .-> Vonage["Vonage Verify v2 / SMS / Voice\nstore-and-forward · <=160 chars"]
```

## Quickstart (5 Minutes, Runs Everywhere)

Requires **macOS (Apple Silicon)** or **Linux (x86_64 / arm64)** with [Ollama](https://ollama.com/) running locally.

```sh
# 1. Install `nightwatch`, embedded ClickHouse (`libchdb`), and the best model for your RAM
curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh

# 2. Verify Ollama, specialist model, embedded ClickHouse, and policy
nightwatch doctor

# 3. Watch the built-in station simulator (also serves http://127.0.0.1:8000)
nightwatch run --simulator
```

Switch or add specialist tiers anytime (downloaded from Hugging Face with pinned SHA-256 verification and resumable transfers):

```sh
# Inspect published tiers vs what is installed in local Ollama
nightwatch models

# Pull a specific tier (default | balanced | small | tiny | all) without reinstalling the binary
curl -fsSL https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh | sh -s -- --model-only --model balanced
```

## Four Distilled Models on Hugging Face

All four Round 3 text-only GGUF specialists, Ollama Modelfiles, and `SHA256SUMS.txt` are published at **[huggingface.co/barbarosydev/nightwatch-r3-gguf](https://huggingface.co/barbarosydev/nightwatch-r3-gguf)**. Even the **610 MB** `tiny` tier beats untuned **Gemma 4 12B** (`87.5%`) on our locked 40-incident held-out exam:

| Tier | Ollama Tag | Base Model | Quant | Size | RAM Rule | Held-Out Tool+Args | Median Latency |
| --- | --- | --- | --- | ---: | --- | ---: | ---: |
| **`default`** | `nightwatch-gemma4-e2b` | Gemma 4 E2B | `Q5_K_M` | 3.46 GB | ≥ 12 GB | **97.5%** | 203 ms |
| **`balanced`** | `nightwatch-qwen35-2b` | Qwen3.5 2B | `Q5_K_M` | 1.35 GB | 6–11 GB | **95.0%** | 332 ms |
| **`small`** | `nightwatch-qwen35-0.8b` | Qwen3.5 0.8B | `Q8_0` | 774 MB | 4–5 GB | **92.5%** | 208 ms |
| **`tiny`** | `nightwatch-qwen3-0.6b` | Qwen3 0.6B | `Q8_0` | 610 MB | < 4 GB | **90.0%** | 104 ms |
| *Reference* | *`gemma4:12b` (untuned)* | *Gemma 4 12B* | — | *7.36 GB* | — | *87.5%* | *378 ms* |

See the [Models Guide](https://barbarosydev.github.io/nightwatch-agent/docs/models.html) for manual `curl` + `ollama create` instructions and air-gapped installation, or read the [Benchmark Deep Dive](https://barbarosydev.github.io/nightwatch-agent/blog/benchmarks.html) for how the specialists were distilled and evaluated.

## Built With

- **[distil labs](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#distil)** — Teacher evaluation, synthetic data expansion (`36 -> 1,513` verified rows), and distillation for all 4 specialists (`$7.28` total spend).
- **[Google DeepMind Gemma 4 & Qwen](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#models)** — Open weights slimmed to text-only GGUF for fast local inference.
- **[ClickHouse (`chDB`)](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#clickhouse)** — Embedded in-process OLAP engine for hash-chained audit logs, hourly rollups, and read-only SQL.
- **[Vonage](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#vonage)** — Verify v2 2FA approval codes, zero-PII store-and-forward SMS alerts, and Voice TTS escalation.
- **[Aikido Security](https://barbarosydev.github.io/nightwatch-agent/blog/integrations.html#aikido)** — Continuous SAST, secret, and supply-chain scanning across MCP, pre-commit, and GitHub PR gates.

## Project Status

Nightwatch `v1.x` is **safe to evaluate on live machines**. Log watching, root-cause inference, guardrails, policy decisions, Vonage 2FA approvals, paging, and the hash-chained audit trail are all real. The remediation handlers behind the six tools (`restart_service`, `free_disk`, `retry_upload`, `quarantine_upload`, `escalate`, `ignore`) are **simulated**: Nightwatch records exactly what it would have run, but never executes host commands. See the [CHANGELOG](CHANGELOG.md) for release history.

## Repository Layout

| Path | What lives there |
| --- | --- |
| [`cmd/nightwatch`](cmd/nightwatch) | CLI entrypoint: `doctor`, `models`, `run`, `triage`, `policy`, `page`, `query`, `audit`, `report` |
| [`internal/engine`](internal/engine) | Coordinates inference, guardrails, policy hot-reload, ClickHouse audit, approvals, and paging |
| [`internal/ollama`](internal/ollama) · [`internal/models`](internal/models) | Loopback-only Ollama client (`temperature=0`, no proxies or redirects) and the published model catalog |
| [`internal/guardrails`](internal/guardrails) | Strict 6-tool schema, single-call enforcement, lexical grounding, shell-metacharacter blocking |
| [`internal/policy`](internal/policy) | `policy.yaml` parser and the `AUTO` / `ASK` / `NEVER` decision gate (unknown targets fail closed) |
| [`internal/redaction`](internal/redaction) | Linear-time RE2 scrubbing of tokens, emails, VINs, IPs, usernames, and phone numbers |
| [`internal/audit`](internal/audit) | Embedded ClickHouse (`chdb-go/v2`) store, SHA-256 hash chain, rollup MVs, CSV export |
| [`internal/vonage`](internal/vonage) | Verify v2 2FA, zero-PII SMS outbox, and Voice TTS escalation |
| [`internal/server`](internal/server) | Zero-CDN local console at `127.0.0.1:8000` with strict CSP and CSRF defenses |
| [`internal/watcher`](internal/watcher) · [`internal/simulator`](internal/simulator) | Tripwire detection, 5–15 line burst coalescing, rotation-safe tailing, and the built-in station simulator |
| [`site/`](site) | Product website, docs, and engineering blog deployed to GitHub Pages |
| [`install.sh`](install.sh) · [`scripts/`](scripts) | SHA-256-verified installer, `libchdb` setup, and offline macOS bundle packaging |

## Local Development

```sh
# Fetch pinned, SHA-256-verified libchdb into ~/.nightwatch/lib
task setup:chdb

# Run format, vet, gitleaks, Aikido secrets scan, race-detector tests, and pure-Go build
task ci

# Build 4 standalone air-gapped macOS Apple Silicon per-model .tar.gz bundles
task package:macos

# Preview the product website, docs, and engineering blog locally
python3 -m http.server 4173 --bind 127.0.0.1 --directory site
```

See [AGENTS.md](AGENTS.md) for architecture details, MCP configuration (`.mcp.json`), and safety rules.

## Contributing & Security

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the dev loop and the hard rules every change must keep (offline core, simulated actions, strict CSP, zero secrets). Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## Author

Built by **[Barbaros Yildiz](https://github.com/barbarosydev)**, a Senior Data & Platform Engineer in Berlin working on cloud-scale data platforms, Kubernetes IaC, and production-patterned AI agents. Connect on [LinkedIn](https://www.linkedin.com/in/barbaros-yildiz/).

Released under the [MIT License](LICENSE).
